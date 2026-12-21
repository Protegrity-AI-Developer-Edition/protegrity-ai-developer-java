package com.protegrity.ap.java.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

/**
 * Reads the certificates that a Mac's administrator marked as trusted (for example the Zscaler
 * root installed by IT), for JDKs before 23 whose {@code KeychainStore} only returns certificates
 * with per-user trust settings.
 *
 * <p>Follows the rules of JDK 23+ (JDK-8320362), and is stricter: a certificate in the System
 * keychain is used only if the admin trust settings trust it for TLS. A certificate is skipped if
 * any of its settings is "Never Trust", if it has no admin trust settings, or if its trust is
 * limited to other uses, applications or host names. Settings without an explicit result (or an
 * empty list) count only for self-signed certificates, as in the JDK.
 *
 * <p>Uses Apple's {@code /usr/bin/security} tool (fixed path, no shell, no admin rights). Any
 * failure returns no certificates, so the SDK falls back to what it trusted without this class.
 *
 * @since 1.2.0
 */
final class MacTrustSettings {

    private static final Logger logger = LoggerFactory.getLogger(MacTrustSettings.class);

    static final String SECURITY = "/usr/bin/security";
    static final String SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain";
    private static final long TIMEOUT_SECONDS = 5;

    // kSecTrustSettingsResult values
    private static final int TRUST_ROOT = 1;
    private static final int TRUST_AS_ROOT = 2;
    private static final int DENY = 3;

    // Policies that cover TLS server certificates, by name and by OID (DER, as exported).
    private static final Set<String> TLS_POLICY_NAMES =
        Collections.unmodifiableSet(new HashSet<>(Arrays.asList("sslServer", "basicX509")));
    private static final Set<String> TLS_POLICY_OIDS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
        "2A864886F763640103",     // 1.2.840.113635.100.1.3 Apple SSL
        "2A864886F763640102")));  // 1.2.840.113635.100.1.2 Apple X.509 basic

    /** How a certificate is trusted by the admin trust settings. */
    enum Trust {
        /** An explicit "trust root" / "trust as root" result. */
        EXPLICIT,
        /** No explicit result; trusted only if the certificate is self-signed. */
        IF_SELF_SIGNED
    }

    /** Runs a command and writes its standard output to a file. Replaceable in tests. */
    interface CommandRunner {
        /** Returns the exit code. */
        int run(List<String> command, Path stdout) throws IOException, InterruptedException;
    }

    static final CommandRunner DEFAULT_RUNNER = MacTrustSettings::runProcess;
    // Test hook: only tests assign it, before the code under test runs on the same thread.
    static CommandRunner runner = DEFAULT_RUNNER;

    private MacTrustSettings() {
    }

    /** Admin-trusted certificates from the System keychain; empty on any failure. */
    static List<X509Certificate> adminTrustedRoots() {
        Path dir = null;
        try {
            dir = createPrivateTempDirectory();
            Path settings = dir.resolve("admin-trust.plist");
            Path pem = dir.resolve("system.pem");
            Path ignored = dir.resolve("out.txt");

            // Exits non-zero when there are no admin trust settings.
            if (runner.run(Arrays.asList(SECURITY, "trust-settings-export", "-d", settings.toString()), ignored) != 0
                    || !Files.isRegularFile(settings)) {
                logger.debug("No macOS admin trust settings found");
                return Collections.emptyList();
            }
            Map<String, Trust> trusted;
            try (InputStream in = Files.newInputStream(settings)) {
                trusted = trustedSha1(in);
            }
            if (trusted.isEmpty()) {
                return Collections.emptyList();
            }
            if (runner.run(Arrays.asList(SECURITY, "find-certificate", "-a", "-p", SYSTEM_KEYCHAIN), pem) != 0) {
                logger.debug("Could not list the macOS System keychain");
                return Collections.emptyList();
            }
            List<X509Certificate> roots = select(SystemTrust.fromPemBundle(pem), trusted);
            logger.debug("Using {} admin-trusted certificate(s) from the macOS System keychain", roots.size());
            return roots;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Collections.emptyList();
        } catch (Exception e) {
            logger.debug("Could not read macOS admin trust settings: {}", e.toString());
            return Collections.emptyList();
        } finally {
            deleteQuietly(dir);
        }
    }

    /** A new temporary directory only the current user can access (mode 0700 where POSIX is supported). */
    static Path createPrivateTempDirectory() throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Files.createTempDirectory("pty-trust",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        // No POSIX permissions here (for example Windows), so the mode cannot be set. This code only
        // runs on macOS in practice, so this fallback is effectively never reached. If it is, the
        // default Windows temp directory is per-user (Sonar S5443).
        return Files.createTempDirectory("pty-trust"); // NOSONAR S5443 fallback is not used on macOS
    }

    /** Certificates trusted per {@code trustedSha1} (keyed by SHA-1 fingerprint). */
    static List<X509Certificate> select(List<X509Certificate> certs, Map<String, Trust> trustedSha1)
            throws GeneralSecurityException {
        List<X509Certificate> result = new ArrayList<>();
        for (X509Certificate cert : certs) {
            Trust trust = trustedSha1.get(sha1(cert));
            if (trust == Trust.EXPLICIT || (trust == Trust.IF_SELF_SIGNED && selfSigned(cert))) {
                result.add(cert);
            }
        }
        return result;
    }

    private static boolean selfSigned(X509Certificate cert) {
        try {
            if (!cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
                return false;
            }
            cert.verify(cert.getPublicKey());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static String sha1(X509Certificate cert) throws GeneralSecurityException {
        // macOS keys its trust settings by SHA-1 fingerprint, so SHA-1 is needed to look a certificate up.
        // It is an identifier here, not a signature or integrity check: the certificates come from the
        // admin-controlled System keychain and are still validated normally (Sonar S4790).
        byte[] digest = MessageDigest.getInstance("SHA-1").digest(cert.getEncoded()); // NOSONAR S4790 lookup key, not a security use
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) {
            hex.append(String.format("%02X", b));
        }
        return hex.toString();
    }

    /**
     * Upper-case SHA-1 fingerprints of certificates trusted for TLS in an exported trust settings
     * plist, with how they are trusted.
     */
    static Map<String, Trust> trustedSha1(InputStream plist)
            throws ParserConfigurationException, SAXException, IOException {
        Element root = parse(plist).getDocumentElement();
        Element top = firstChildElement(root, "dict");
        if (top == null) {
            return Collections.emptyMap();
        }
        Object trustList = dict(top).get("trustList");
        if (!(trustList instanceof Element) || !"dict".equals(((Element) trustList).getTagName())) {
            return Collections.emptyMap();
        }
        Map<String, Trust> result = new HashMap<>();
        for (Map.Entry<String, Object> entry : dict((Element) trustList).entrySet()) {
            if (!(entry.getValue() instanceof Element) || !"dict".equals(((Element) entry.getValue()).getTagName())) {
                continue;
            }
            Trust trust = trustForTls(dict((Element) entry.getValue()).get("trustSettings"));
            if (trust != null) {
                result.put(entry.getKey().trim().toUpperCase(Locale.ROOT), trust);
            }
        }
        return result;
    }

    private static Trust trustForTls(Object settings) {
        if (!(settings instanceof Element) || !"array".equals(((Element) settings).getTagName())) {
            return null;
        }
        List<Element> constraints = childElements((Element) settings);
        if (constraints.isEmpty()) {
            // An empty list means "trust for every use" (self-signed certificates only, as in the JDK).
            return Trust.IF_SELF_SIGNED;
        }
        Trust trust = null;
        for (Element constraint : constraints) {
            if (!"dict".equals(constraint.getTagName())) {
                return null;
            }
            Map<String, Object> c = dict(constraint);
            Object resultValue = c.get("kSecTrustSettingsResult");
            int result = integer(resultValue);
            // "Never Trust" for any use rejects the certificate, as in the JDK.
            if (result == DENY) {
                return null;
            }
            if (!appliesToTls(c)) {
                continue;
            }
            if (result == TRUST_ROOT || result == TRUST_AS_ROOT) {
                trust = Trust.EXPLICIT;
            } else if (resultValue == null && trust == null) {
                trust = Trust.IF_SELF_SIGNED;
            }
        }
        return trust;
    }

    // Constraints limited to an application, a host name or key usage are not applied.
    private static boolean appliesToTls(Map<String, Object> c) {
        if (c.containsKey("kSecTrustSettingsApplication")
                || c.containsKey("kSecTrustSettingsPolicyString")
                || c.containsKey("kSecTrustSettingsKeyUsage")) {
            return false;
        }
        Object name = c.get("kSecTrustSettingsPolicyName");
        Object policy = c.get("kSecTrustSettingsPolicy");
        if (name == null && policy == null) {
            return true;
        }
        if (name instanceof Element) {
            return TLS_POLICY_NAMES.contains(((Element) name).getTextContent().trim());
        }
        return policy instanceof Element && "data".equals(((Element) policy).getTagName())
            && TLS_POLICY_OIDS.contains(hexOfBase64(((Element) policy).getTextContent()));
    }

    private static String hexOfBase64(String text) {
        try {
            StringBuilder hex = new StringBuilder();
            for (byte b : Base64.getMimeDecoder().decode(text.trim())) {
                hex.append(String.format("%02X", b));
            }
            return hex.toString();
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static int integer(Object value) {
        if (value instanceof Element && "integer".equals(((Element) value).getTagName())) {
            try {
                return Integer.parseInt(((Element) value).getTextContent().trim());
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        return -1;
    }

    private static Map<String, Object> dict(Element dict) {
        Map<String, Object> map = new LinkedHashMap<>();
        String key = null;
        for (Element child : childElements(dict)) {
            if ("key".equals(child.getTagName())) {
                key = child.getTextContent();
            } else if (key != null) {
                map.put(key, child);
                key = null;
            }
        }
        return map;
    }

    private static List<Element> childElements(Element parent) {
        List<Element> result = new ArrayList<>();
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element) {
                result.add((Element) n);
            }
        }
        return result;
    }

    private static Element firstChildElement(Element parent, String tag) {
        for (Element child : childElements(parent)) {
            if (tag.equals(child.getTagName())) {
                return child;
            }
        }
        return null;
    }

    // The plist declares Apple's DTD; never fetch it or expand entities.
    private static Document parse(InputStream in)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        factory.setValidating(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(in);
    }

    private static int runProcess(List<String> command, Path stdout) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command)
            .redirectOutput(stdout.toFile())
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
        // No input, so the tool can never wait for a password.
        process.getOutputStream().close();
        if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IOException("timed out: " + command.get(1));
        }
        return process.exitValue();
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null) {
            return;
        }
        try (java.util.stream.Stream<Path> files = Files.list(dir)) {
            files.forEach(MacTrustSettings::deleteFile);
        } catch (IOException ignored) {
            // best effort
        }
        deleteFile(dir);
    }

    private static void deleteFile(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException e) {
            logger.debug("Could not delete {}: {}", path, e.toString());
        }
    }

    /** Whether this JDK's {@code KeychainStore} lacks admin-trusted certificates (before JDK 23). */
    static boolean neededFor(int javaFeatureVersion) {
        return javaFeatureVersion < 23;
    }
}
