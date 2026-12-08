package com.protegrity.ap.java.config;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

import org.apache.http.impl.client.HttpClientBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Trusts the operating system's certificate store, in addition to the JDK's own list, for the
 * SDK's HTTPS connections.
 *
 * <p>Networks with HTTPS inspection (for example Zscaler) re-sign traffic with a company root
 * certificate that IT installs in the operating system's store but not in the JDK. Without this,
 * every call fails with {@code PKIX path building failed}.
 *
 * <ul>
 *   <li>Applies only to the SDK's own HTTP clients; the JVM-wide default is never changed.</li>
 *   <li>Certificates and host names are always verified. A server is accepted only if the JDK
 *       list or the operating system store vouches for it.</li>
 *   <li>Disabled with {@code PTY_USE_SYSTEM_CERTS=0} (also {@code false}, {@code no},
 *       {@code off}), or when {@code javax.net.ssl.trustStore} or {@code javax.net.ssl.trustStoreType}
 *       is set: explicit settings win.</li>
 *   <li>If the operating system store cannot be read, the JDK default is used.</li>
 * </ul>
 *
 * <p>Stores read: Windows {@code Windows-ROOT} (and {@code Windows-ROOT-LOCALMACHINE} where the
 * JDK has it); macOS {@code KeychainStore} (and {@code KeychainStore-ROOT} on newer JDKs), plus,
 * before JDK 23, admin-trusted System keychain certificates via {@link MacTrustSettings};
 * elsewhere {@code SSL_CERT_FILE} or the distribution's PEM bundle.
 *
 * @since 1.2.0
 */
public final class SystemTrust {

    /** Environment variable that turns the feature off. */
    public static final String ENV_VAR = "PTY_USE_SYSTEM_CERTS";

    private static final Logger logger = LoggerFactory.getLogger(SystemTrust.class);

    private static final Set<String> OFF_VALUES =
        Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList("0", "false", "no", "off")));

    private static final List<String> LINUX_BUNDLES = Collections.unmodifiableList(Arrays.asList(
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem"));

    private static final Object LOCK = new Object();
    /** The result of the one-time build; {@code context} is null when none could be built. */
    private static final class Built {
        private final SSLContext context;

        private Built(SSLContext context) {
            this.context = context;
        }
    }

    // Null until built.
    private static final AtomicReference<Built> CACHED = new AtomicReference<>();

    private SystemTrust() {
    }

    /** Whether the operating system store should be trusted, per the environment and JVM settings. */
    public static boolean enabled() {
        String value = Env.getNonEmpty(ENV_VAR);
        if (value != null && OFF_VALUES.contains(value.trim().toLowerCase(Locale.ROOT))) {
            return false;
        }
        return isEmpty(System.getProperty("javax.net.ssl.trustStore"))
            && isEmpty(System.getProperty("javax.net.ssl.trustStoreType"));
    }

    private static boolean isEmpty(String value) {
        return value == null || value.isEmpty();
    }

    /**
     * The SSL context to use for SDK connections, or {@code null} to use the JDK default
     * (feature disabled, or the operating system store could not be read).
     */
    public static SSLContext sslContext() {
        if (!enabled()) {
            return null;
        }
        Built built = CACHED.get();
        if (built == null) {
            synchronized (LOCK) {
                built = CACHED.get();
                if (built == null) {
                    built = new Built(buildFromOperatingSystem());
                    CACHED.set(built);
                }
            }
        }
        return built.context;
    }

    /** A new Apache client builder that uses {@link #sslContext()} when available. */
    public static HttpClientBuilder clientBuilder() {
        HttpClientBuilder builder = HttpClientBuilder.create();
        SSLContext context = sslContext();
        if (context != null) {
            // Apache's default host name verifier stays in place.
            builder.setSSLContext(context);
        }
        return builder;
    }

    /** Apply {@link #sslContext()} to an HTTPS connection; other connections are left alone. */
    public static void apply(HttpURLConnection connection) {
        if (connection instanceof HttpsURLConnection) {
            SSLContext context = sslContext();
            if (context != null) {
                ((HttpsURLConnection) connection).setSSLSocketFactory(context.getSocketFactory());
            }
        }
    }

    /** Forget the cached context. For unit tests only. */
    public static void resetForTesting() {
        synchronized (LOCK) {
            CACHED.set(null);
        }
    }

    private static SSLContext buildFromOperatingSystem() {
        try {
            List<X509Certificate> certs = operatingSystemCertificates();
            if (certs.isEmpty()) {
                logger.debug("No operating system certificates found; using the JDK default");
                return null;
            }
            return build(certs);
        } catch (Exception | LinkageError e) {
            logger.debug("Could not use the operating system certificate store; using the JDK default: {}",
                e.toString());
            return null;
        }
    }

    /** An SSL context trusting the JDK default list plus {@code extraRoots}. */
    static SSLContext build(Collection<X509Certificate> extraRoots) throws GeneralSecurityException, IOException {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {combinedTrustManager(extraRoots)}, null);
        return context;
    }

    static EitherTrustManager combinedTrustManager(Collection<X509Certificate> extraRoots)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        int i = 0;
        for (X509Certificate cert : extraRoots) {
            store.setCertificateEntry("os-" + i++, cert);
        }
        return new EitherTrustManager(trustManager(null), trustManager(store));
    }

    private static X509ExtendedTrustManager trustManager(KeyStore store) throws GeneralSecurityException {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);
        for (TrustManager tm : factory.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager) {
                return (X509ExtendedTrustManager) tm;
            }
        }
        throw new GeneralSecurityException("No X509 trust manager available");
    }

    static List<X509Certificate> operatingSystemCertificates() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        List<X509Certificate> certs = new ArrayList<>();
        if (os.startsWith("windows")) {
            certs.addAll(fromKeyStore("Windows-ROOT"));
            certs.addAll(fromKeyStore("Windows-ROOT-LOCALMACHINE"));
        } else if (os.startsWith("mac")) {
            certs.addAll(fromKeyStore("KeychainStore"));
            certs.addAll(fromKeyStore("KeychainStore-ROOT"));
            if (MacTrustSettings.neededFor(Runtime.version().feature())) {
                certs.addAll(MacTrustSettings.adminTrustedRoots());
            }
        } else {
            certs.addAll(fromPemBundle(linuxBundle()));
        }
        return certs;
    }

    private static Path linuxBundle() {
        String custom = Env.getNonEmpty("SSL_CERT_FILE");
        if (custom != null) {
            return Paths.get(custom);
        }
        for (String candidate : LINUX_BUNDLES) {
            Path path = Paths.get(candidate);
            if (Files.isReadable(path)) {
                return path;
            }
        }
        return null;
    }

    private static List<X509Certificate> fromKeyStore(String type) {
        List<X509Certificate> certs = new ArrayList<>();
        try {
            KeyStore store = KeyStore.getInstance(type);
            store.load(null, null);
            for (Enumeration<String> aliases = store.aliases(); aliases.hasMoreElements();) {
                Certificate cert = store.getCertificate(aliases.nextElement());
                if (cert instanceof X509Certificate) {
                    certs.add((X509Certificate) cert);
                }
            }
        } catch (Exception e) {
            logger.debug("Certificate store {} not available: {}", type, e.toString());
        }
        return certs;
    }

    static List<X509Certificate> fromPemBundle(Path path) {
        List<X509Certificate> certs = new ArrayList<>();
        if (path == null) {
            return certs;
        }
        try (InputStream in = Files.newInputStream(path)) {
            for (Certificate cert : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                if (cert instanceof X509Certificate) {
                    certs.add((X509Certificate) cert);
                }
            }
        } catch (Exception e) {
            logger.debug("Could not read certificate bundle {}: {}", path, e.toString());
        }
        return certs;
    }

    /** Accepts a chain if the first trust manager does, otherwise if the second does. */
    static final class EitherTrustManager extends X509ExtendedTrustManager {

        private final X509ExtendedTrustManager first;
        private final X509ExtendedTrustManager second;

        EitherTrustManager(X509ExtendedTrustManager first, X509ExtendedTrustManager second) {
            this.first = first;
            this.second = second;
        }

        private interface Check {
            void run(X509ExtendedTrustManager tm) throws CertificateException;
        }

        private void either(Check check) throws CertificateException {
            try {
                check.run(first);
            } catch (CertificateException e) {
                try {
                    check.run(second);
                } catch (CertificateException e2) {
                    e.addSuppressed(e2);
                    throw e;
                }
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            either(tm -> tm.checkServerTrusted(chain, authType));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            either(tm -> tm.checkServerTrusted(chain, authType, socket));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            either(tm -> tm.checkServerTrusted(chain, authType, engine));
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            either(tm -> tm.checkClientTrusted(chain, authType));
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            either(tm -> tm.checkClientTrusted(chain, authType, socket));
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            either(tm -> tm.checkClientTrusted(chain, authType, engine));
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            Set<X509Certificate> all = new LinkedHashSet<>(Arrays.asList(first.getAcceptedIssuers()));
            all.addAll(Arrays.asList(second.getAcceptedIssuers()));
            return all.toArray(new X509Certificate[0]);
        }
    }
}
