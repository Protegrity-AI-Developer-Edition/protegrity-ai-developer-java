package com.protegrity.ap.java.sso;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.protegrity.ap.java.config.Env;

/** Shared fixtures for the SSO tests. */
public final class SsoTestSupport {

    public static final String PORTAL = "https://account.developer-edition.protegrity.com";
    public static final String API = "https://api.developer-edition.protegrity.com";
    public static final String DOMAIN = "https://auth.developer-edition.protegrity.com";
    public static final String ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Abc123";
    public static final String CLIENT_ID = "client123";
    public static final ObjectMapper MAPPER = new ObjectMapper();

    private SsoTestSupport() {
    }

    /** Isolated environment: credentials and config files point into {@code dir}. */
    public static Map<String, String> env(Path dir, String... pairs) {
        Map<String, String> env = new HashMap<>();
        env.put("PTY_CREDENTIALS_FILE", dir.resolve("credentials.json").toString());
        env.put("PTY_CONFIG_FILE", dir.resolve("config.yaml").toString());
        for (int i = 0; i < pairs.length; i += 2) {
            env.put(pairs[i], pairs[i + 1]);
        }
        Env.setForTesting(env);
        return env;
    }

    public static Map<String, String> credentialFields() {
        Map<String, String> f = new LinkedHashMap<>();
        f.put("cognito_domain", DOMAIN);
        f.put("client_id", CLIENT_ID);
        f.put("protect_host", API);
        f.put("provider", "google");
        f.put("refresh_token", "refresh-token-value");
        f.put("api_key", "abcd1234secretkey");
        f.put("obtained_at", "2030-01-01T00:00:00Z");
        f.put("refresh_expires_at", "2099-01-31T00:00:00Z");
        return f;
    }

    public static SsoCredentials credentials() {
        return new SsoCredentials(credentialFields());
    }

    /** Write credentials as `pty auth login` does: owner-only JSON at PTY_CREDENTIALS_FILE. */
    public static Path saveCredentials(Map<String, String> fields) throws IOException {
        ObjectNode doc = MAPPER.createObjectNode();
        doc.put("schema_version", SsoCredentials.SCHEMA_VERSION);
        fields.forEach(doc::put);
        Path path = SsoCredentials.path();
        Files.createDirectories(path.toAbsolutePath().getParent());
        Files.write(path, MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(doc));
        if (SsoCredentials.isPosix(path)) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
        return path;
    }

    public static String jwt(Map<String, Object> claims) {
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        try {
            return enc.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(MAPPER.writeValueAsBytes(claims)) + ".sig";
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Path tempDir() throws IOException {
        Path dir = Files.createTempDirectory("pty-sso-test");
        dir.toFile().deleteOnExit();
        return dir;
    }

    public static HttpTransport.Response json(int status, String body) {
        return new HttpTransport.Response(status, body);
    }

    /** A scripted transport: responses are matched by URL suffix, in order. */
    public static final class FakeTransport implements HttpTransport {

        public static final class Request {
            public final String url;
            public final Map<String, String> headers;
            public final String body;

            Request(String url, Map<String, String> headers, String body) {
                this.url = url;
                this.headers = headers;
                this.body = body;
            }
        }

        private final Map<String, Deque<Object>> responses = new LinkedHashMap<>();
        public final List<Request> requests = new ArrayList<>();

        /** Queue a response (or an IOException) for URLs ending with {@code suffix}. */
        public FakeTransport on(String suffix, Object response) {
            responses.computeIfAbsent(suffix, k -> new ArrayDeque<>()).add(response);
            return this;
        }

        public List<Request> requestsTo(String suffix) {
            List<Request> out = new ArrayList<>();
            for (Request r : requests) {
                if (r.url.endsWith(suffix)) {
                    out.add(r);
                }
            }
            return out;
        }

        @Override
        public synchronized Response post(String url, Map<String, String> headers, String body,
                                          int timeoutSeconds) throws IOException {
            requests.add(new Request(url, new LinkedHashMap<>(headers), body));
            for (Map.Entry<String, Deque<Object>> e : responses.entrySet()) {
                if (url.endsWith(e.getKey()) && !e.getValue().isEmpty()) {
                    Object r = e.getValue().size() > 1 ? e.getValue().poll() : e.getValue().peek();
                    if (r instanceof IOException) {
                        throw (IOException) r;
                    }
                    return (Response) r;
                }
            }
            throw new IOException("unexpected request POST " + url);
        }
    }
}
