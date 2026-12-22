package com.protegrity.ap.java.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.protegrity.ap.java.config.Env;
import com.protegrity.ap.java.config.SDKConfig;
import com.protegrity.ap.java.sso.SsoTestSupport;
import com.protegrity.ap.java.sso.SsoTestSupport.FakeTransport;

/**
 * Cross-SDK auth resolution cases shared with the Python SDK.
 *
 * <p>Runs every case in {@code src/test/resources/cross_sdk/cases.json}. The Python SDK runs the
 * same cases, so both SDKs pick the same auth mode or raise the same error for the same
 * credentials file and environment.
 *
 * <p>System properties:
 * <ul>
 *   <li>{@code crossSdk.case=<id>}: run only that case</li>
 *   <li>{@code crossSdk.casesFile=<path>}: read the cases from another file</li>
 * </ul>
 */
@RunWith(Parameterized.class)
public class CrossSdkFixturesTest {

    static final int SUPPORTED_FORMAT_VERSION = 1;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final JsonNode DOC = loadDocument();

    private final String id;
    private final JsonNode testCase;
    private Path dir;

    public CrossSdkFixturesTest(String id, JsonNode testCase) {
        this.id = id;
        this.testCase = testCase;
    }

    @Parameters(name = "{0}")
    public static Collection<Object[]> cases() {
        checkFormat();
        String only = System.getProperty("crossSdk.case");
        List<Object[]> out = new ArrayList<>();
        for (JsonNode c : DOC.get("cases")) {
            String caseId = c.get("id").asText();
            if (only == null || only.isEmpty() || only.equals(caseId)) {
                out.add(new Object[] {caseId, c});
            }
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("No cross-SDK case with id " + only);
        }
        return out;
    }

    private static void checkFormat() {
        if (DOC.path("format_version").asInt() != SUPPORTED_FORMAT_VERSION) {
            throw new IllegalStateException("Unsupported cross-SDK format_version " + DOC.get("format_version"));
        }
        Set<String> ids = new HashSet<>();
        for (JsonNode c : DOC.get("cases")) {
            String caseId = c.get("id").asText();
            if (!ids.add(caseId)) {
                throw new IllegalStateException("Duplicate cross-SDK case id " + caseId);
            }
            JsonNode expect = c.get("expect");
            if (expect.has("mode") == expect.has("error")) {
                throw new IllegalStateException(caseId + ": expect needs exactly one of mode, error");
            }
        }
    }

    private static JsonNode loadDocument() {
        String file = System.getProperty("crossSdk.casesFile");
        try {
            if (file != null && !file.isEmpty()) {
                return MAPPER.readTree(Files.readAllBytes(Paths.get(file)));
            }
            try (InputStream in = CrossSdkFixturesTest.class.getResourceAsStream("/cross_sdk/cases.json")) {
                if (in == null) {
                    throw new IllegalStateException("cross_sdk/cases.json is not on the test classpath");
                }
                return MAPPER.readTree(in);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read the cross-SDK cases: " + e.getMessage(), e);
        }
    }

    @After
    public void tearDown() {
        Env.reset();
        SSOAuthProvider.resetRefreshFailure();
    }

    @Test
    public void resolve() throws Exception {
        if (testCase.path("posix_only").asBoolean(false)) {
            assumeTrue("POSIX file permissions", isPosix());
        }
        FakeTransport transport = setUp();
        JsonNode expect = testCase.get("expect");

        if (expect.has("error")) {
            try {
                String[] result = resolve(transport);
                fail(id + ": expected an error, got mode " + result[0]);
            } catch (AuthenticationException e) {
                for (JsonNode fragment : expect.get("error")) {
                    assertTrue(id + ": " + e.getMessage(), e.getMessage().contains(fragment.asText()));
                }
            }
            return;
        }

        String[] result = resolve(transport);
        assertEquals(id, expect.get("mode").asText(), result[0]);
        if (expect.has("protect_host")) {
            assertEquals(id, expect.get("protect_host").asText(), result[1]);
        }
    }

    /** Resolve the auth mode the way {@code Protector} does, without protect calls. */
    private static String[] resolve(FakeTransport transport) throws AuthenticationException {
        SDKConfig config = SDKConfig.load();
        String mode = AuthProviderFactory.detectAuthMode(config);
        String ssoHost = null;
        // sso is fully checked by the provider; other providers would contact a real service,
        // so only their selection is compared.
        if ("sso".equals(mode)) {
            SSOAuthProvider provider = new SSOAuthProvider(transport);
            provider.initialize();
            ssoHost = provider.getProtectHost();
        }
        return new String[] {mode, config.withAuthMode(mode, ssoHost).get("protect_host")};
    }

    private FakeTransport setUp() throws IOException {
        dir = SsoTestSupport.tempDir();
        Path protegrity = dir.resolve("home").resolve(".protegrity");
        Path credsPath = protegrity.resolve("credentials.json");
        Path configPath = protegrity.resolve("config.yaml");

        Map<String, String> env = new HashMap<>();
        env.put("PTY_CREDENTIALS_FILE", credsPath.toString());
        env.put("PTY_CONFIG_FILE", configPath.toString());
        Iterator<Map.Entry<String, JsonNode>> vars = testCase.path("env").fields();
        while (vars.hasNext()) {
            Map.Entry<String, JsonNode> v = vars.next();
            env.put(v.getKey(), v.getValue().asText());
        }
        Env.setForTesting(env);

        if (testCase.has("credentials")) {
            String mode = testCase.path("credentials_file_mode").asText("0600");
            writePrivate(credsPath, credentialsText(testCase.get("credentials")), mode);
        }
        if (testCase.has("config_file")) {
            writePrivate(configPath, testCase.get("config_file").asText(), "0600");
        }

        JsonNode token = testCase.has("token_response")
            ? testCase.get("token_response") : DOC.get("default_token_response");
        JsonNode body = token.get("body");
        return new FakeTransport().on("/oauth2/token",
            SsoTestSupport.json(token.get("status").asInt(), body == null ? "" : body.toString()));
    }

    private static String credentialsText(JsonNode spec) throws IOException {
        if (spec.has("raw")) {
            return spec.get("raw").asText();
        }
        ObjectNode data = DOC.get("base_credentials").deepCopy();
        Iterator<Map.Entry<String, JsonNode>> set = spec.path("set").fields();
        while (set.hasNext()) {
            Map.Entry<String, JsonNode> f = set.next();
            data.set(f.getKey(), f.getValue());
        }
        for (JsonNode key : spec.path("remove")) {
            data.remove(key.asText());
        }
        return MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(data) + "\n";
    }

    private boolean isPosix() {
        return Paths.get("").toAbsolutePath().getFileSystem()
            .supportedFileAttributeViews().contains("posix");
    }

    private void writePrivate(Path path, String text, String octalMode) throws IOException {
        Files.createDirectories(path.getParent());
        Files.write(path, text.getBytes(StandardCharsets.UTF_8));
        if (isPosix()) {
            Files.setPosixFilePermissions(path, permissions(Integer.parseInt(octalMode, 8)));
        }
    }

    private static Set<PosixFilePermission> permissions(int mode) {
        PosixFilePermission[] order = {
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE,
            PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE,
        };
        Set<PosixFilePermission> perms = EnumSet.noneOf(PosixFilePermission.class);
        for (int i = 0; i < order.length; i++) {
            if ((mode & (1 << (8 - i))) != 0) {
                perms.add(order[i]);
            }
        }
        return perms;
    }
}
