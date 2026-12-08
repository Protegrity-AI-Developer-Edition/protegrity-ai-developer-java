package com.protegrity.ap.java.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.protegrity.ap.java.config.Env;
import com.protegrity.ap.java.sso.SsoTestSupport;

public class SSOAuthProviderTest {

    private static final long SECOND = 1_000_000_000L;

    private Path dir;
    private final AtomicLong clock = new AtomicLong(1_000 * SECOND);

    @Before
    public void setUp() throws Exception {
        dir = SsoTestSupport.tempDir();
        SsoTestSupport.env(dir);
    }

    @After
    public void tearDown() {
        Env.reset();
        SSOAuthProvider.resetRefreshFailure();
    }

    private static HttpResponseBuilder tokens(String idToken, int expiresIn) {
        return new HttpResponseBuilder(idToken, expiresIn);
    }

    private static final class HttpResponseBuilder {
        final String body;

        HttpResponseBuilder(String idToken, int expiresIn) {
            body = "{\"id_token\":\"" + idToken + "\",\"expires_in\":" + expiresIn + "}";
        }
    }

    private SSOAuthProvider provider(SsoTestSupport.FakeTransport transport, String host) {
        return new SSOAuthProvider(SsoTestSupport.credentials(), host, 5, transport, clock::get);
    }

    @Test
    public void initializeRefreshesAndSetsHeaders() throws Exception {
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 3600).body));
        SSOAuthProvider p = provider(transport, null);
        p.initialize();

        assertEquals("sso", p.getAuthMode());
        assertEquals(SsoTestSupport.API, p.getProtectHost());
        Map<String, String> headers = p.authenticateRequest("POST", SsoTestSupport.API + "/v1/protect",
            new HashMap<>(), new byte[0]);
        assertEquals("abcd1234secretkey", headers.get("x-api-key"));
        assertEquals("Bearer id-1", headers.get("Authorization"));

        SsoTestSupport.FakeTransport.Request r = transport.requests.get(0);
        assertEquals(SsoTestSupport.DOMAIN + "/oauth2/token", r.url);
        assertTrue(r.body.contains("grant_type=refresh_token"));
        assertTrue(r.body.contains("refresh_token=refresh-token-value"));
        assertTrue(r.body.contains("client_id=" + SsoTestSupport.CLIENT_ID));
    }

    @Test
    public void refreshesBeforeExpiry() throws Exception {
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 3600).body))
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-2", 3600).body));
        SSOAuthProvider p = provider(transport, null);
        p.initialize();

        // Refresh is due between 3600-300-120 and 3600-300 seconds.
        clock.addAndGet(3000 * SECOND);
        assertEquals("Bearer id-1",
            p.authenticateRequest("POST", "u", new HashMap<>(), null).get("Authorization"));
        assertEquals(1, transport.requests.size());

        clock.addAndGet(300 * SECOND);
        assertEquals("Bearer id-2",
            p.authenticateRequest("POST", "u", new HashMap<>(), null).get("Authorization"));
        assertEquals(2, transport.requests.size());
    }

    @Test
    public void shortLifetimeRefreshesAfterMinimum() throws Exception {
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 60).body));
        SSOAuthProvider p = provider(transport, null);
        p.initialize();
        clock.addAndGet(29 * SECOND);
        p.authenticateRequest("POST", "u", new HashMap<>(), null);
        assertEquals(1, transport.requests.size());
        clock.addAndGet(1 * SECOND);
        p.authenticateRequest("POST", "u", new HashMap<>(), null);
        assertEquals(2, transport.requests.size());
    }

    @Test
    public void expiredSignIn() throws Exception {
        for (String error : new String[] {"invalid_grant", "unauthorized_client", "invalid_client"}) {
            SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
                .on("/oauth2/token", SsoTestSupport.json(400, "{\"error\":\"" + error + "\"}"));
            try {
                provider(transport, null).initialize();
                fail(error);
            } catch (AuthenticationException e) {
                assertEquals(SSOAuthProvider.EXPIRED_MESSAGE, e.getMessage());
            }
        }
    }

    @Test
    public void refreshFailureDuringRequest() throws Exception {
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 3600).body))
            .on("/oauth2/token", SsoTestSupport.json(400, "{\"error\":\"invalid_grant\"}"));
        SSOAuthProvider p = provider(transport, null);
        p.initialize();
        clock.addAndGet(4000 * SECOND);
        try {
            p.authenticateRequest("POST", "u", new HashMap<>(), null);
            fail();
        } catch (SSOAuthProvider.SessionRefreshException e) {
            assertEquals(SSOAuthProvider.EXPIRED_MESSAGE, e.getMessage());
        }
    }

    @Test
    public void failedRefreshIsNotRetriedFor30Seconds() throws Exception {
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(403, "{\"message\":\"Forbidden\"}"));
        for (int i = 0; i < 10; i++) {
            try {
                provider(transport, null).initialize();
                fail();
            } catch (AuthenticationException e) {
                assertEquals("Could not refresh your sign-in: The sign-in service returned 403",
                    e.getMessage());
            }
        }
        assertEquals(1, transport.requests.size());

        clock.addAndGet(SSOAuthProvider.RETRY_AFTER_FAILURE_SECONDS * SECOND);
        try {
            provider(transport, null).initialize();
            fail();
        } catch (AuthenticationException e) {
            assertEquals(2, transport.requests.size());
        }
    }

    @Test
    public void successfulRefreshClearsTheFailure() throws Exception {
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(503, "{}"))
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 3600).body))
            .on("/oauth2/token", SsoTestSupport.json(503, "{}"));
        try {
            provider(transport, null).initialize();
            fail();
        } catch (AuthenticationException expected) {
            // first attempt fails
        }
        clock.addAndGet(SSOAuthProvider.RETRY_AFTER_FAILURE_SECONDS * SECOND);
        SSOAuthProvider p = provider(transport, null);
        p.initialize();
        assertEquals(2, transport.requests.size());

        // A later failure is again tried once, not held back by the old one.
        clock.addAndGet(4000 * SECOND);
        try {
            p.authenticateRequest("POST", "u", new HashMap<>(), null);
            fail();
        } catch (SSOAuthProvider.SessionRefreshException expected) {
            assertEquals(3, transport.requests.size());
        }
    }

    @Test
    public void configuredHostMustMatchSignIn() throws Exception {
        Env.setForTesting(Map.of("DEV_EDITION_HOST", "api.dev.example.com"));
        try {
            provider(new SsoTestSupport.FakeTransport(), "https://api.dev.example.com").initialize();
            fail();
        } catch (AuthenticationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("Your SSO sign-in is for " + SsoTestSupport.API));
        }
    }

    @Test
    public void storedHostMustBeAllowed() throws Exception {
        Map<String, String> fields = SsoTestSupport.credentialFields();
        fields.put("protect_host", "https://evil.example.com");
        SSOAuthProvider p = new SSOAuthProvider(new com.protegrity.ap.java.sso.SsoCredentials(fields), null, 5,
            new SsoTestSupport.FakeTransport(), clock::get);
        try {
            p.initialize();
            fail();
        } catch (AuthenticationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("not an allowed Developer Edition host"));
        }
    }

    @Test
    public void noArgConstructorRequiresSignIn() {
        try {
            new SSOAuthProvider().initialize();
            fail();
        } catch (AuthenticationException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("PTY_AUTH_MODE=sso but no credentials file was found at "));
        }
    }

    @Test
    public void noArgConstructorRejectsTeamEditionHost() throws Exception {
        SsoTestSupport.saveCredentials(SsoTestSupport.credentialFields());
        SsoTestSupport.env(dir, "PTY_CP_HOST", "https://te.example.com/pty");
        try {
            new SSOAuthProvider().initialize();
            fail();
        } catch (AuthenticationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("Team Edition host https://te.example.com/pty"));
        }
    }

    @Test
    public void newApiKeyForbiddenIsRetriedOnlyWithinActivationWindow() throws Exception {
        long signedIn = java.time.Instant.parse("2030-01-01T00:00:00Z").toEpochMilli();
        AtomicLong wall = new AtomicLong(signedIn + 10_000);
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 3600).body));
        SSOAuthProvider p = provider(transport, null);
        p.wallClockMillis = wall::get;
        p.initialize();
        String forbidden = "{\"message\":\"Forbidden\"}";

        assertEquals(5_000, p.retryDelayMillis(403, forbidden));
        assertEquals(0, p.retryDelayMillis(403, "{\"Message\":\"User is not authorized\"}"));
        assertEquals(0, p.retryDelayMillis(401, "{\"message\":\"Unauthorized\"}"));
        assertEquals(0, p.retryDelayMillis(403, "<html>Forbidden</html>"));
        wall.set(signedIn + 118_000);
        assertEquals(2_000, p.retryDelayMillis(403, forbidden));
        wall.set(signedIn + 120_000);
        assertEquals(0, p.retryDelayMillis(403, forbidden));
    }

    @Test
    public void unparseableSignInTimeIsNotRetried() throws Exception {
        Map<String, String> fields = SsoTestSupport.credentialFields();
        fields.put("obtained_at", "not-a-date");
        SsoTestSupport.FakeTransport transport = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, tokens("id-1", 3600).body));
        SSOAuthProvider p = new SSOAuthProvider(new com.protegrity.ap.java.sso.SsoCredentials(fields),
            null, 5, transport, clock::get);
        p.initialize();
        assertEquals(0, p.retryDelayMillis(403, "{\"message\":\"Forbidden\"}"));
    }
}
