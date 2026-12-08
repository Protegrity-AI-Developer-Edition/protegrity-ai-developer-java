package com.protegrity.ap.java.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.protegrity.ap.java.config.Env;
import com.protegrity.ap.java.config.SDKConfig;
import com.protegrity.ap.java.sso.SsoCredentials;
import com.protegrity.ap.java.sso.SsoTestSupport;

/** Auth mode resolution with {@code pty auth login} credentials. */
public class AuthProviderFactorySsoTest {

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

    private void env(String... pairs) {
        SsoTestSupport.env(dir, pairs);
    }

    private static String detect() throws AuthenticationException {
        return AuthProviderFactory.detectAuthMode(SDKConfig.load());
    }

    private static void assertDetectFails(String expected) {
        try {
            detect();
            fail("expected: " + expected);
        } catch (AuthenticationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains(expected));
        }
    }

    @Test
    public void ssoDetectedFromCredentialsFile() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        assertEquals("sso", detect());
        assertEquals("sso", AuthProviderFactory.detectAuthMode());
    }

    @Test
    public void ssoAllowedWithDeHost() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        env("PTY_CP_HOST", SsoTestSupport.API);
        assertEquals("sso", detect());
    }

    @Test
    public void nothingConfigured() {
        assertDetectFails("Cannot determine auth mode. Run `pty auth login` (Developer Edition)");
    }

    @Test
    public void legacyVariablesTakePrecedence() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        env("DEV_EDITION_EMAIL", "a@b.c", "DEV_EDITION_PASSWORD", "p", "DEV_EDITION_API_KEY", "k");
        assertEquals("cognito", detect());
    }

    @Test
    public void partialLegacyVariablesFail() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        env("DEV_EDITION_EMAIL", "a@b.c");
        assertDetectFails("Incomplete Developer Edition credentials: DEV_EDITION_EMAIL set but "
            + "DEV_EDITION_PASSWORD, DEV_EDITION_API_KEY missing.");
    }

    @Test
    public void partialApiKeyOnlyFails() {
        env("DEV_EDITION_API_KEY", "k", "DEV_EDITION_PASSWORD", "p");
        assertDetectFails("Incomplete Developer Edition credentials: DEV_EDITION_PASSWORD, "
            + "DEV_EDITION_API_KEY set but DEV_EDITION_EMAIL missing.");
    }

    @Test
    public void emailAndPasswordWithoutApiKeyFail() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        env("DEV_EDITION_EMAIL", "a@b.c", "DEV_EDITION_PASSWORD", "p");
        assertDetectFails("Incomplete Developer Edition credentials: DEV_EDITION_EMAIL, "
            + "DEV_EDITION_PASSWORD set but DEV_EDITION_API_KEY missing.");
    }

    @Test
    public void teamEditionHostSkipsPartialLegacyCheck() throws Exception {
        env("DEV_EDITION_EMAIL", "a@b.c", "DEV_EDITION_PASSWORD", "p",
            "PTY_CP_HOST", "https://te.example.com", "AWS_PROFILE", "x");
        assertEquals("aws_iam", detect());
    }

    @Test
    public void fullTrioWithTeamEditionHostConflicts() {
        env("DEV_EDITION_EMAIL", "a@b.c", "DEV_EDITION_PASSWORD", "p", "DEV_EDITION_API_KEY", "k",
            "PTY_CP_HOST", "https://te.example.com");
        assertDetectFails("Conflicting credentials");
    }

    @Test
    public void devEditionHostAloneIsNotACredential() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        env("DEV_EDITION_HOST", "api.dev.example.com");
        assertEquals("sso", detect());
    }

    @Test
    public void teamEditionHostBlocksSso() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        env("PTY_CP_HOST", "https://te.example.com/pty");
        assertDetectFails("PTY_CP_HOST is set but no auth credentials found");

        env("PTY_CP_HOST", "https://te.example.com/pty", "PTY_STATIC_TOKEN", "t");
        assertEquals("bearer_token", detect());
    }

    @Test
    public void teamEditionHostFromConfigFileBlocksSso() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        Files.write(dir.resolve("config.yaml"),
            "protect_host: https://te.example.com/pty\n".getBytes(StandardCharsets.UTF_8));
        assertDetectFails("Cannot determine auth mode");
        assertEquals("https://te.example.com/pty", AuthProviderFactory.teamEditionHost(SDKConfig.load()));
    }

    @Test
    public void teamEditionHostHelper() {
        assertNull(AuthProviderFactory.teamEditionHost(SDKConfig.load()));
        env("PTY_CP_HOST", SsoTestSupport.API);
        assertNull(AuthProviderFactory.teamEditionHost(SDKConfig.load()));
        env("PTY_CP_HOST", "https://te.example.com");
        assertEquals("https://te.example.com", AuthProviderFactory.teamEditionHost(SDKConfig.load()));
    }

    @Test
    public void corruptCredentialsFileIsAnError() throws Exception {
        Path path = SsoCredentials.path();
        Files.write(path, "{".getBytes(StandardCharsets.UTF_8));
        if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
        assertDetectFails("pty auth login");
    }

    @Test
    public void explicitSsoMode() throws Exception {
        env("PTY_AUTH_MODE", "sso");
        assertEquals("sso", detect());
        try {
            AuthProviderFactory.create("sso");
            fail();
        } catch (AuthenticationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("no credentials file was found"));
        }
    }

    @Test
    public void explicitAwsIamWithoutTeamEditionHostFails() {
        env("PTY_AUTH_MODE", "aws_iam");
        assertDetectFails("PTY_AUTH_MODE=aws_iam but PTY_CP_HOST is not set. "
            + "The SDK cannot use SigV4 without a Team Edition endpoint. Set PTY_CP_HOST");

        env("PTY_AUTH_MODE", "aws_iam", "DEV_EDITION_EMAIL", "a@b.c", "DEV_EDITION_PASSWORD", "p",
            "DEV_EDITION_API_KEY", "k");
        assertDetectFails("To use Developer Edition, unset: PTY_AUTH_MODE, AWS_ACCESS_KEY_ID");
    }

    @Test
    public void explicitModeWithLeftoverVariablesIsStillUsed() throws Exception {
        env("PTY_AUTH_MODE", "aws_iam", "PTY_CP_HOST", "https://te.example.com", "AWS_PROFILE", "x",
            "DEV_EDITION_EMAIL", "a@b.c", "DEV_EDITION_PASSWORD", "p", "DEV_EDITION_API_KEY", "k");
        assertEquals("aws_iam", detect());

        env("PTY_AUTH_MODE", "cognito", "PTY_CP_HOST", "https://te.example.com", "AWS_PROFILE", "x");
        assertEquals("cognito", detect());
    }

    @Test
    public void teamEditionModeIsInferredFromTheEnvironment() throws Exception {
        env("PTY_CP_HOST", "https://te.example.com", "PTY_TOKEN_ENDPOINT", "https://idp.example.com/token");
        assertEquals("bearer_token", detect());

        env("PTY_CP_HOST", "https://te.example.com", "PTY_CLIENT_CERT", "/tmp/client.pem");
        assertEquals("mtls", detect());
    }
}
