package com.protegrity.ap.java.sso;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.Test;

import com.fasterxml.jackson.databind.node.ObjectNode;

public class TokenEndpointTest {

    @Test
    public void requestPostsFormAndParsesJson() throws Exception {
        SsoTestSupport.FakeTransport t = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(200, "{\"id_token\":\"x\"}"));
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", "a b&c");
        assertEquals("x", TokenEndpoint.request(t, SsoTestSupport.DOMAIN, form, 5).get("id_token").asText());

        SsoTestSupport.FakeTransport.Request r = t.requests.get(0);
        assertEquals(SsoTestSupport.DOMAIN + "/oauth2/token", r.url);
        assertEquals("application/x-www-form-urlencoded", r.headers.get("Content-Type"));
        assertEquals("grant_type=refresh_token&refresh_token=a+b%26c", r.body);
    }

    @Test
    public void oauthErrorIsReported() throws Exception {
        SsoTestSupport.FakeTransport t = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", SsoTestSupport.json(400, "{\"error\":\"invalid_grant\"}"));
        try {
            TokenEndpoint.request(t, SsoTestSupport.DOMAIN, Map.of(), 5);
            fail();
        } catch (TokenEndpoint.TokenEndpointException e) {
            assertEquals("invalid_grant", e.getError());
            assertEquals(400, e.getStatus());
        }
    }

    @Test
    public void networkErrorIsReported() throws Exception {
        SsoTestSupport.FakeTransport t = new SsoTestSupport.FakeTransport()
            .on("/oauth2/token", new IOException("boom"));
        try {
            TokenEndpoint.request(t, SsoTestSupport.DOMAIN, Map.of(), 5);
            fail();
        } catch (TokenEndpoint.TokenEndpointException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("boom"));
        }
    }

    @Test
    public void jwtClaimsDecodesPayload() {
        ObjectNode claims = TokenEndpoint.jwtClaims(SsoTestSupport.jwt(Map.of("email", "a@b.c", "exp", 5)));
        assertEquals("a@b.c", claims.get("email").asText());
        assertEquals(0, TokenEndpoint.jwtClaims("garbage").size());
        assertEquals(0, TokenEndpoint.jwtClaims(null).size());
    }
}
