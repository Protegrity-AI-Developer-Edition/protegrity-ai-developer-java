package com.protegrity.ap.java.sso;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.protegrity.ap.java.config.Env;

public class SsoCredentialsTest {

    private Path dir;

    @Before
    public void setUp() throws Exception {
        dir = SsoTestSupport.tempDir();
        SsoTestSupport.env(dir);
    }

    @After
    public void tearDown() {
        Env.reset();
    }

    private static boolean posix() {
        return Files.exists(Path.of("/")) && Path.of("/").getFileSystem()
            .supportedFileAttributeViews().contains("posix");
    }

    @Test
    public void pathHonoursEnvironment() {
        assertEquals(dir.resolve("credentials.json"), SsoCredentials.path());
    }

    @Test
    public void defaultPathIsUnderHome() {
        Env.setForTesting(Map.of());
        assertEquals(Path.of(System.getProperty("user.home"), ".protegrity", "credentials.json"),
            SsoCredentials.path());
    }

    @Test
    public void missingFileLoadsAsNull() throws Exception {
        assertNull(SsoCredentials.load());
    }

    @Test
    public void loadsFileWrittenByPythonCli() throws Exception {
        writeRaw("{\n  \"schema_version\": 1,\n"
            + "  \"environment\": \"prod\",\n"
            + "  \"portal_url\": \"" + SsoTestSupport.PORTAL + "\",\n"
            + "  \"cognito_domain\": \"" + SsoTestSupport.DOMAIN + "\",\n"
            + "  \"client_id\": \"" + SsoTestSupport.CLIENT_ID + "\",\n"
            + "  \"issuer\": \"" + SsoTestSupport.ISSUER + "\",\n"
            + "  \"protect_host\": \"" + SsoTestSupport.API + "\",\n"
            + "  \"provider\": \"github\",\n"
            + "  \"refresh_token\": \"r-token\",\n"
            + "  \"api_key\": \"k-123\",\n"
            + "  \"obtained_at\": \"2030-01-01T00:00:00Z\",\n"
            + "  \"refresh_expires_at\": \"2030-01-31T00:00:00Z\"\n}\n");
        SsoCredentials loaded = SsoCredentials.load();
        assertEquals(SsoTestSupport.API, loaded.protectHost());
        assertEquals(SsoTestSupport.DOMAIN, loaded.cognitoDomain());
        assertEquals(SsoTestSupport.CLIENT_ID, loaded.clientId());
        assertEquals("r-token", loaded.refreshToken());
        assertEquals("k-123", loaded.apiKey());
        assertEquals("github", loaded.get("provider"));
    }

    @Test
    public void refusesFileReadableByOthers() throws Exception {
        assumeTrue(posix());
        Path path = SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"));
        try {
            SsoCredentials.load();
            fail();
        } catch (CredentialsException e) {
            assertTrue(e.getMessage().contains("readable by other users"));
            assertTrue(e.getMessage().contains("chmod 600"));
        }
    }

    private Path writeRaw(String json) throws Exception {
        Path path = SsoCredentials.path();
        Files.write(path, json.getBytes(StandardCharsets.UTF_8));
        if (posix()) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
        return path;
    }

    @Test
    public void rejectsCorruptFile() throws Exception {
        writeRaw("not json");
        try {
            SsoCredentials.load();
            fail();
        } catch (CredentialsException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("pty auth login"));
        }
    }

    @Test
    public void rejectsUnknownSchemaVersion() throws Exception {
        writeRaw("{\"schema_version\": 2}");
        try {
            SsoCredentials.load();
            fail();
        } catch (CredentialsException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("unsupported schema_version"));
        }
    }

    @Test
    public void rejectsMissingFields() throws Exception {
        writeRaw("{\"schema_version\": 1, \"api_key\": \"k\"}");
        try {
            SsoCredentials.load();
            fail();
        } catch (CredentialsException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("is missing"));
            assertTrue(e.getMessage(), e.getMessage().contains("refresh_token"));
        }
    }
}
