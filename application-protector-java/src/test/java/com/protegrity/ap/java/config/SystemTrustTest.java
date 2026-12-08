package com.protegrity.ap.java.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import com.protegrity.ap.java.sso.ApacheHttpTransport;
import com.protegrity.ap.java.sso.HttpTransport;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

public class SystemTrustTest {

    private static final char[] PASS = "changeit".toCharArray();

    private static Path dir;
    private static Path caPem;
    private static Path otherCaPem;
    private static HttpsServer server;
    private static int port;

    private String savedTrustStore;
    private String savedTrustStoreType;

    @BeforeClass
    public static void startServer() throws Exception {
        dir = Files.createTempDirectory("systemtrust");
        caPem = dir.resolve("ca.pem");
        otherCaPem = dir.resolve("other-ca.pem");
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=SDK Test Company Root", "-ext", "bc:c", "-validity", "2",
            "-keystore", "ca.p12", "-storetype", "PKCS12", "-storepass", "changeit");
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", "ca.p12",
            "-storepass", "changeit", "-file", "ca.pem");
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=SDK Test Other Root", "-ext", "bc:c", "-validity", "2",
            "-keystore", "other.p12", "-storetype", "PKCS12", "-storepass", "changeit");
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", "other.p12",
            "-storepass", "changeit", "-file", "other-ca.pem");
        keytool("-genkeypair", "-alias", "server", "-keyalg", "RSA", "-keysize", "2048",
            "-dname", "CN=localhost", "-validity", "2",
            "-keystore", "server.p12", "-storetype", "PKCS12", "-storepass", "changeit");
        keytool("-certreq", "-alias", "server", "-keystore", "server.p12",
            "-storepass", "changeit", "-file", "server.csr");
        keytool("-gencert", "-alias", "ca", "-keystore", "ca.p12", "-storepass", "changeit",
            "-infile", "server.csr", "-outfile", "server.pem", "-rfc",
            "-ext", "san=dns:localhost", "-validity", "2");
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", "ca.pem",
            "-keystore", "server.p12", "-storepass", "changeit");
        keytool("-importcert", "-alias", "server", "-file", "server.pem",
            "-keystore", "server.p12", "-storepass", "changeit");

        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(dir.resolve("server.p12"))) {
            keys.load(in, PASS);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, PASS);
        SSLContext serverContext = SSLContext.getInstance("TLS");
        serverContext.init(kmf.getKeyManagers(), null, null);

        server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverContext));
        server.createContext("/", exchange -> {
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterClass
    public static void stopServer() throws IOException {
        if (server != null) {
            server.stop(0);
        }
        if (dir != null) {
            for (File f : dir.toFile().listFiles()) {
                Files.deleteIfExists(f.toPath());
            }
            Files.deleteIfExists(dir);
        }
    }

    @Before
    public void setUp() {
        savedTrustStore = System.getProperty("javax.net.ssl.trustStore");
        savedTrustStoreType = System.getProperty("javax.net.ssl.trustStoreType");
        System.clearProperty("javax.net.ssl.trustStore");
        System.clearProperty("javax.net.ssl.trustStoreType");
        Env.setForTesting(Collections.emptyMap());
        SystemTrust.resetForTesting();
    }

    @After
    public void tearDown() {
        restore("javax.net.ssl.trustStore", savedTrustStore);
        restore("javax.net.ssl.trustStoreType", savedTrustStoreType);
        Env.reset();
        SystemTrust.resetForTesting();
    }

    private static void restore(String name, String value) {
        if (value == null) {
            System.clearProperty(name);
        } else {
            System.setProperty(name, value);
        }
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

    private static X509Certificate pem(Path path) throws Exception {
        try (InputStream in = Files.newInputStream(path)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    private static int get(CloseableHttpClient client, String host) throws IOException {
        try (CloseableHttpClient c = client;
             CloseableHttpResponse r = c.execute(new HttpGet("https://" + host + ":" + port + "/"))) {
            return r.getStatusLine().getStatusCode();
        }
    }

    private static void env(String... pairs) {
        Map<String, String> vars = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            vars.put(pairs[i], pairs[i + 1]);
        }
        Env.setForTesting(vars);
    }

    private static boolean linuxLike() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return !os.startsWith("windows") && !os.startsWith("mac");
    }

    // ── settings ────────────────────────────────────────────────────────────

    @Test
    public void enabledByDefault() {
        assertTrue(SystemTrust.enabled());
    }

    @Test
    public void optOutValuesDisable() {
        for (String value : Arrays.asList("0", "false", "FALSE", "no", "off", " Off ")) {
            env(SystemTrust.ENV_VAR, value);
            assertFalse(value, SystemTrust.enabled());
            assertNull(value, SystemTrust.sslContext());
        }
    }

    @Test
    public void otherValuesKeepItOn() {
        for (String value : Arrays.asList("1", "true", "yes", "")) {
            env(SystemTrust.ENV_VAR, value);
            assertTrue(value, SystemTrust.enabled());
        }
    }

    @Test
    public void explicitJvmTrustStoreWins() {
        System.setProperty("javax.net.ssl.trustStore", dir.resolve("whatever.jks").toString());
        assertFalse(SystemTrust.enabled());
        assertNull(SystemTrust.sslContext());
    }

    @Test
    public void explicitJvmTrustStoreTypeWins() {
        System.setProperty("javax.net.ssl.trustStoreType", "Windows-ROOT");
        assertFalse(SystemTrust.enabled());
    }

    @Test
    public void unreadableStoreFallsBackToJdkDefault() {
        assumeTrue(linuxLike());
        env("SSL_CERT_FILE", dir.resolve("missing.pem").toString());
        assertNull(SystemTrust.sslContext());
        assertNotNull(SystemTrust.clientBuilder().build());
    }

    @Test
    public void pemBundleIsRead() throws Exception {
        List<X509Certificate> certs = SystemTrust.fromPemBundle(caPem);
        assertEquals(1, certs.size());
        assertEquals(pem(caPem), certs.get(0));
    }

    // ── TLS behavior ────────────────────────────────────────────────────────

    @Test
    public void jdkDefaultRejectsCompanyRoot() throws Exception {
        try {
            get(HttpClientBuilder.create().build(), "localhost");
            fail("expected a certificate error");
        } catch (SSLException expected) {
            // the test root is not in the JDK list
        }
    }

    @Test
    public void companyRootFromOperatingSystemIsTrusted() throws Exception {
        SSLContext context = SystemTrust.build(Collections.singletonList(pem(caPem)));
        assertEquals(200, get(HttpClientBuilder.create().setSSLContext(context).build(), "localhost"));
    }

    @Test
    public void jdkRootsStillTrusted() throws Exception {
        X509Certificate company = pem(caPem);
        List<X509Certificate> issuers = Arrays.asList(
            SystemTrust.combinedTrustManager(Collections.singletonList(company)).getAcceptedIssuers());
        assertTrue(issuers.contains(company));
        assertTrue("JDK roots missing", issuers.size() > 1);
    }

    @Test
    public void unrelatedRootIsRejected() throws Exception {
        SSLContext context = SystemTrust.build(Collections.singletonList(pem(otherCaPem)));
        try {
            get(HttpClientBuilder.create().setSSLContext(context).build(), "localhost");
            fail("expected a certificate error");
        } catch (SSLException expected) {
            // the server's root is not trusted
        }
    }

    @Test
    public void hostNameIsStillChecked() throws Exception {
        SSLContext context = SystemTrust.build(Collections.singletonList(pem(caPem)));
        try {
            get(HttpClientBuilder.create().setSSLContext(context).build(), "127.0.0.1");
            fail("expected a host name error");
        } catch (SSLException expected) {
            // the certificate is for localhost only
        }
    }

    @Test
    public void sdkTransportTrustsOperatingSystemBundle() throws Exception {
        assumeTrue(linuxLike());
        env("SSL_CERT_FILE", caPem.toString());
        HttpTransport.Response r = new ApacheHttpTransport().post(
            "https://localhost:" + port + "/", Collections.emptyMap(), "", 5);
        assertEquals(200, r.status());
    }

    @Test
    public void sdkTransportOptOutUsesJdkDefault() throws Exception {
        assumeTrue(linuxLike());
        env("SSL_CERT_FILE", caPem.toString(), SystemTrust.ENV_VAR, "0");
        try {
            new ApacheHttpTransport().post("https://localhost:" + port + "/", Collections.emptyMap(), "", 5);
            fail("expected a certificate error");
        } catch (SSLException expected) {
            // opted out: the JDK list does not include the test root
        }
    }

    @Test
    public void httpsUrlConnectionUsesOperatingSystemBundle() throws Exception {
        assumeTrue(linuxLike());
        env("SSL_CERT_FILE", caPem.toString());
        HttpURLConnection conn = (HttpURLConnection) new URL("https://localhost:" + port + "/").openConnection();
        SystemTrust.apply(conn);
        try {
            assertEquals(200, conn.getResponseCode());
        } finally {
            conn.disconnect();
        }
    }

    @Test
    public void applyIgnoresPlainHttp() throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL("http://localhost:1/").openConnection();
        SystemTrust.apply(conn);
        conn.disconnect();
    }

    @Test
    public void macAdminTrustedRootIsUsedEndToEnd() throws Exception {
        org.junit.Assume.assumeTrue(Runtime.version().feature() < 23);
        String osName = System.getProperty("os.name");
        String rootSha1 = MacTrustSettings.sha1(pem(caPem));
        byte[] rootPem = Files.readAllBytes(caPem);
        MacTrustSettings.runner = (command, stdout) -> {
            if ("trust-settings-export".equals(command.get(1))) {
                Files.write(Paths.get(command.get(3)), ("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
                    + "<key>trustList</key><dict><key>" + rootSha1 + "</key><dict>"
                    + "<key>trustSettings</key><array/></dict></dict></dict></plist>")
                    .getBytes(StandardCharsets.UTF_8));
            } else {
                Files.write(stdout, rootPem);
            }
            return 0;
        };
        try {
            System.setProperty("os.name", "Mac OS X");
            SystemTrust.resetForTesting();
            assertNotNull(SystemTrust.sslContext());
        } finally {
            System.setProperty("os.name", osName);
            MacTrustSettings.runner = MacTrustSettings.DEFAULT_RUNNER;
        }
        HttpTransport.Response r = new ApacheHttpTransport().post(
            "https://localhost:" + port + "/", Collections.emptyMap(), "", 5);
        assertEquals(200, r.status());
    }

    @Test
    public void macWithoutAdminTrustFallsBackToJdkDefault() throws Exception {
        String osName = System.getProperty("os.name");
        MacTrustSettings.runner = (command, stdout) -> 1;
        try {
            System.setProperty("os.name", "Mac OS X");
            SystemTrust.resetForTesting();
            assertNull(SystemTrust.sslContext());
        } finally {
            System.setProperty("os.name", osName);
            MacTrustSettings.runner = MacTrustSettings.DEFAULT_RUNNER;
        }
    }
}
