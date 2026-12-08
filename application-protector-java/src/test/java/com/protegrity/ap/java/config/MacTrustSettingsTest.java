package com.protegrity.ap.java.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

/** macOS admin trust settings, with the {@code security} tool replaced by fixed output. */
public class MacTrustSettingsTest {

    private static Path dir;
    private static X509Certificate root;        // self-signed
    private static X509Certificate issued;      // signed by root
    private static String rootPem;
    private static String issuedPem;

    private final List<List<String>> commands = new ArrayList<>();

    @BeforeClass
    public static void createCertificates() throws Exception {
        dir = Files.createTempDirectory("mactrust");
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=Mac Test Root", "-ext", "bc:c", "-validity", "2",
            "-keystore", "ca.p12", "-storetype", "PKCS12", "-storepass", "changeit");
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", "ca.p12",
            "-storepass", "changeit", "-file", "ca.pem");
        keytool("-genkeypair", "-alias", "leaf", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=Mac Test Leaf", "-validity", "2",
            "-keystore", "leaf.p12", "-storetype", "PKCS12", "-storepass", "changeit");
        keytool("-certreq", "-alias", "leaf", "-keystore", "leaf.p12",
            "-storepass", "changeit", "-file", "leaf.csr");
        keytool("-gencert", "-alias", "ca", "-keystore", "ca.p12", "-storepass", "changeit",
            "-infile", "leaf.csr", "-outfile", "leaf.pem", "-rfc", "-validity", "2");
        rootPem = new String(Files.readAllBytes(dir.resolve("ca.pem")), StandardCharsets.US_ASCII);
        issuedPem = new String(Files.readAllBytes(dir.resolve("leaf.pem")), StandardCharsets.US_ASCII);
        root = pem(rootPem);
        issued = pem(issuedPem);
    }

    @AfterClass
    public static void cleanUp() throws IOException {
        if (dir != null) {
            for (File f : dir.toFile().listFiles()) {
                Files.deleteIfExists(f.toPath());
            }
            Files.deleteIfExists(dir);
        }
    }

    @After
    public void restoreRunner() {
        MacTrustSettings.runner = MacTrustSettings.DEFAULT_RUNNER;
    }

    private static void keytool(String... args) throws Exception {
        String exe = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows")
            ? "keytool.exe" : "keytool";
        List<String> command = new ArrayList<>();
        command.add(Paths.get(System.getProperty("java.home"), "bin", exe).toString());
        command.addAll(Arrays.asList(args));
        Process p = new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true).start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue("keytool timed out", p.waitFor(60, TimeUnit.SECONDS));
        assertEquals("keytool " + String.join(" ", args) + ": " + output, 0, p.exitValue());
    }

    private static X509Certificate pem(String text) throws Exception {
        try (InputStream in = new ByteArrayInputStream(text.getBytes(StandardCharsets.US_ASCII))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    private static final String HEADER = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";

    /** An exported trust settings plist with one certificate entry. */
    private static String plist(String sha1, String trustSettingsArray) {
        return HEADER + "<plist version=\"1.0\"><dict>"
            + "<key>trustList</key><dict>"
            + "<key>" + sha1 + "</key><dict>"
            + "<key>issuerName</key><data>AAAA</data>"
            + "<key>modDate</key><date>2026-01-01T00:00:00Z</date>"
            + "<key>serialNumber</key><data>AQ==</data>"
            + "<key>trustSettings</key>" + trustSettingsArray
            + "</dict></dict>"
            + "<key>trustVersion</key><integer>1</integer>"
            + "</dict></plist>";
    }

    private static String setting(String... keyValues) {
        StringBuilder b = new StringBuilder("<dict>");
        for (int i = 0; i < keyValues.length; i += 2) {
            b.append("<key>").append(keyValues[i]).append("</key>").append(keyValues[i + 1]);
        }
        return b.append("</dict>").toString();
    }

    private static String array(String... settings) {
        return "<array>" + String.join("", settings) + "</array>";
    }

    private static final String SSL_POLICY = "<data>KoZIhvdjZAED</data>";      // 1.2.840.113635.100.1.3
    private static final String SMIME_POLICY = "<data>KoZIhvdjZAEI</data>";    // 1.2.840.113635.100.1.8

    private static Map<String, MacTrustSettings.Trust> parse(String plist) throws Exception {
        return MacTrustSettings.trustedSha1(new ByteArrayInputStream(plist.getBytes(StandardCharsets.UTF_8)));
    }

    private static List<X509Certificate> selected(String trustSettingsArray, X509Certificate cert) throws Exception {
        return MacTrustSettings.select(Collections.singletonList(cert),
            parse(plist(MacTrustSettings.sha1(cert), trustSettingsArray)));
    }

    // ── trust rules ─────────────────────────────────────────────────────────

    @Test
    public void emptySettingsTrustSelfSignedRoot() throws Exception {
        assertEquals(Collections.singletonList(root), selected(array(), root));
    }

    @Test
    public void emptySettingsDoNotTrustNonSelfSigned() throws Exception {
        assertTrue(selected(array(), issued).isEmpty());
    }

    @Test
    public void explicitTrustRootForSsl() throws Exception {
        String a = array(setting(
            "kSecTrustSettingsPolicy", SSL_POLICY,
            "kSecTrustSettingsPolicyName", "<string>sslServer</string>",
            "kSecTrustSettingsResult", "<integer>1</integer>"));
        assertEquals(Collections.singletonList(root), selected(a, root));
        assertEquals(Collections.singletonList(issued), selected(a, issued));
    }

    @Test
    public void trustAsRootAndBasicX509Count() throws Exception {
        String a = array(setting(
            "kSecTrustSettingsPolicyName", "<string>basicX509</string>",
            "kSecTrustSettingsResult", "<integer>2</integer>"));
        assertEquals(Collections.singletonList(issued), selected(a, issued));
    }

    @Test
    public void policyRecognisedByOidWithoutName() throws Exception {
        String a = array(setting("kSecTrustSettingsPolicy", SSL_POLICY,
            "kSecTrustSettingsResult", "<integer>1</integer>"));
        assertEquals(Collections.singletonList(root), selected(a, root));
    }

    @Test
    public void resultWithoutPolicyMeansEveryUse() throws Exception {
        assertEquals(Collections.singletonList(issued),
            selected(array(setting("kSecTrustSettingsResult", "<integer>1</integer>")), issued));
    }

    @Test
    public void missingResultOnlyForSelfSigned() throws Exception {
        String a = array(setting("kSecTrustSettingsPolicyName", "<string>sslServer</string>"));
        assertEquals(Collections.singletonList(root), selected(a, root));
        assertTrue(selected(a, issued).isEmpty());
    }

    @Test
    public void denyAnywhereRejects() throws Exception {
        String a = array(
            setting("kSecTrustSettingsPolicyName", "<string>sslServer</string>",
                "kSecTrustSettingsResult", "<integer>1</integer>"),
            setting("kSecTrustSettingsPolicy", SMIME_POLICY,
                "kSecTrustSettingsPolicyName", "<string>SMIME</string>",
                "kSecTrustSettingsResult", "<integer>3</integer>"));
        assertTrue(selected(a, root).isEmpty());
    }

    @Test
    public void otherPoliciesOnlyAreNotTrustedForTls() throws Exception {
        String a = array(setting("kSecTrustSettingsPolicy", SMIME_POLICY,
            "kSecTrustSettingsPolicyName", "<string>SMIME</string>",
            "kSecTrustSettingsResult", "<integer>1</integer>"));
        assertTrue(selected(a, root).isEmpty());
    }

    @Test
    public void restrictedSettingsAreNotApplied() throws Exception {
        for (String key : Arrays.asList("kSecTrustSettingsPolicyString", "kSecTrustSettingsApplication",
                "kSecTrustSettingsKeyUsage")) {
            String a = array(setting("kSecTrustSettingsPolicyName", "<string>sslServer</string>",
                key, "<string>x</string>", "kSecTrustSettingsResult", "<integer>1</integer>"));
            assertTrue(key, selected(a, root).isEmpty());
        }
    }

    @Test
    public void unspecifiedResultIsNotTrust() throws Exception {
        String a = array(setting("kSecTrustSettingsPolicyName", "<string>sslServer</string>",
            "kSecTrustSettingsResult", "<integer>4</integer>"));
        assertTrue(selected(a, root).isEmpty());
    }

    @Test
    public void certificatesWithoutSettingsAreSkipped() throws Exception {
        Map<String, MacTrustSettings.Trust> trusted = parse(plist("00", array()));
        assertTrue(MacTrustSettings.select(Arrays.asList(root, issued), trusted).isEmpty());
    }

    @Test
    public void fingerprintMatchIsCaseInsensitive() throws Exception {
        String sha1 = MacTrustSettings.sha1(root).toLowerCase(Locale.ROOT);
        assertEquals(Collections.singletonList(root),
            MacTrustSettings.select(Collections.singletonList(root), parse(plist(sha1, array()))));
    }

    @Test
    public void malformedShapesAreIgnored() throws Exception {
        assertTrue(parse(HEADER + "<plist version=\"1.0\"><array/></plist>").isEmpty());
        assertTrue(parse(HEADER + "<plist version=\"1.0\"><dict><key>trustList</key><array/></dict></plist>")
            .isEmpty());
        assertTrue(parse(plist(MacTrustSettings.sha1(root), "<string>x</string>")).isEmpty());
        assertTrue(parse(plist(MacTrustSettings.sha1(root), array("<string>x</string>"))).isEmpty());
        assertTrue(parse(plist(MacTrustSettings.sha1(root),
            array(setting("kSecTrustSettingsResult", "<integer>abc</integer>")))).isEmpty());
    }

    @Test
    public void externalEntitiesAreNotRead() throws Exception {
        Path secret = dir.resolve("secret.txt");
        Files.write(secret, "SECRET".getBytes(StandardCharsets.UTF_8));
        String xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE plist [<!ENTITY x SYSTEM \""
            + secret.toUri() + "\">]>\n<plist version=\"1.0\"><dict><key>trustList</key><dict>"
            + "<key>&x;</key><dict><key>trustSettings</key><array/></dict></dict></dict></plist>";
        Map<String, MacTrustSettings.Trust> result;
        try {
            result = parse(xml);
        } catch (Exception rejected) {
            return;
        }
        assertFalse(result.keySet().toString().contains("SECRET"));
    }

    @Test
    public void onlyNeededBeforeJdk23() {
        assertTrue(MacTrustSettings.neededFor(11));
        assertTrue(MacTrustSettings.neededFor(22));
        assertFalse(MacTrustSettings.neededFor(23));
        assertFalse(MacTrustSettings.neededFor(25));
    }

    // ── running the security tool ───────────────────────────────────────────

    /** Fake security tool: writes {@code plist} for the export and {@code pem} for find-certificate. */
    private void fakeSecurity(int exportExit, String plistText, int findExit, String pemText) {
        MacTrustSettings.runner = (command, stdout) -> {
            commands.add(command);
            if ("trust-settings-export".equals(command.get(1))) {
                if (plistText != null) {
                    Files.write(Paths.get(command.get(3)), plistText.getBytes(StandardCharsets.UTF_8));
                }
                return exportExit;
            }
            Files.write(stdout, pemText.getBytes(StandardCharsets.US_ASCII));
            return findExit;
        };
    }

    @Test
    public void temporaryDirectoryIsPrivateWhereSupported() throws Exception {
        Path created = MacTrustSettings.createPrivateTempDirectory();
        try {
            assertTrue(Files.isDirectory(created));
            if (created.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rwx------", java.nio.file.attribute.PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(created)));
            }
        } finally {
            Files.deleteIfExists(created);
        }
    }

    @Test
    public void workFilesAreExportedIntoAPrivateDirectoryThatIsRemoved() throws Exception {
        List<Path> parents = new ArrayList<>();
        MacTrustSettings.runner = (command, stdout) -> {
            parents.add(stdout.getParent());
            return 1;
        };
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
        assertEquals(1, parents.size());
        assertTrue(parents.get(0).getFileName().toString().startsWith("pty-trust"));
        assertFalse(Files.exists(parents.get(0)));
    }

    @Test
    public void readsAdminTrustedCertificatesFromSystemKeychain() throws Exception {
        fakeSecurity(0, plist(MacTrustSettings.sha1(root), array()), 0, rootPem + issuedPem);
        assertEquals(Collections.singletonList(root), MacTrustSettings.adminTrustedRoots());
        assertEquals(Arrays.asList("/usr/bin/security", "trust-settings-export", "-d"),
            commands.get(0).subList(0, 3));
        assertEquals(Arrays.asList("/usr/bin/security", "find-certificate", "-a", "-p",
            "/Library/Keychains/System.keychain"), commands.get(1));
    }

    @Test
    public void noAdminTrustSettingsMeansNothing() {
        fakeSecurity(1, null, 0, rootPem);
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
        assertEquals(1, commands.size());
    }

    @Test
    public void nothingTrustedSkipsKeychainListing() throws Exception {
        fakeSecurity(0, plist("00", array(setting("kSecTrustSettingsResult", "<integer>3</integer>"))), 0, rootPem);
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
        assertEquals(1, commands.size());
    }

    @Test
    public void keychainListingFailureMeansNothing() throws Exception {
        fakeSecurity(0, plist(MacTrustSettings.sha1(root), array()), 1, rootPem);
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
    }

    @Test
    public void unreadableOutputMeansNothing() {
        fakeSecurity(0, "not xml", 0, rootPem);
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
    }

    @Test
    public void toolErrorsMeanNothing() {
        MacTrustSettings.runner = (command, stdout) -> {
            throw new IOException("Cannot run program \"/usr/bin/security\"");
        };
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
        MacTrustSettings.runner = (command, stdout) -> {
            throw new RuntimeException("unexpected");
        };
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
    }

    @Test
    public void interruptIsPreserved() {
        MacTrustSettings.runner = (command, stdout) -> {
            throw new InterruptedException();
        };
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
        assertTrue(Thread.interrupted());
    }

    @Test
    public void realToolIsHarmlessWhereAbsent() {
        // Not a Mac: /usr/bin/security does not exist, so nothing is added and nothing is thrown.
        org.junit.Assume.assumeFalse(System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("mac"));
        assertTrue(MacTrustSettings.adminTrustedRoots().isEmpty());
    }
}
