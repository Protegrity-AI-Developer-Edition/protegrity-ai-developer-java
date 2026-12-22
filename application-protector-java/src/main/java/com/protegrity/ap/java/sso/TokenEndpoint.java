package com.protegrity.ap.java.sso;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.StringJoiner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Cognito token endpoint client used by {@code SSOAuthProvider} to refresh the session.
 *
 * @since 1.2.0
 */
public final class TokenEndpoint {

    static final ObjectMapper MAPPER = new ObjectMapper();

    private TokenEndpoint() {
    }

    /** The token endpoint refused the request or could not be reached. */
    public static class TokenEndpointException extends Exception {

        private static final long serialVersionUID = 1L;

        private final String error;
        private final int status;

        public TokenEndpointException(String message, String error, int status) {
            super(message);
            this.error = error;
            this.status = status;
        }

        /** OAuth error code (for example {@code invalid_grant}), or {@code null}. */
        public String getError() {
            return error;
        }

        /** HTTP status, or 0 on a network error. */
        public int getStatus() {
            return status;
        }
    }

    /**
     * POST a form to {@code <cognitoDomain>/oauth2/token} and return the JSON body.
     *
     * @throws TokenEndpointException on a network error or a non-200 response
     */
    public static JsonNode request(HttpTransport transport, String cognitoDomain,
                                   Map<String, String> form, int timeoutSeconds)
            throws TokenEndpointException {
        String domain = cognitoDomain.endsWith("/")
            ? cognitoDomain.substring(0, cognitoDomain.length() - 1) : cognitoDomain;
        HttpTransport.Response response;
        try {
            response = transport.post(domain + "/oauth2/token",
                Map.of("Content-Type", "application/x-www-form-urlencoded"), formEncode(form), timeoutSeconds);
        } catch (IOException e) {
            throw new TokenEndpointException(
                "Could not reach the sign-in service: " + e.getMessage(), null, 0);
        }
        JsonNode body = parseJson(response.body());
        if (response.status() != 200 || body == null || !body.isObject()) {
            String error = body != null && body.isObject() && body.path("error").isTextual()
                ? body.get("error").asText() : null;
            throw new TokenEndpointException("The sign-in service returned " + response.status()
                + (error != null ? " (" + error + ")" : ""), error, response.status());
        }
        return body;
    }

    static String formEncode(Map<String, String> form) {
        StringJoiner joiner = new StringJoiner("&");
        for (Map.Entry<String, String> e : form.entrySet()) {
            joiner.add(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
        }
        return joiner.toString();
    }

    static JsonNode parseJson(String body) {
        try {
            return body == null || body.isEmpty() ? null : MAPPER.readTree(body);
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Decode a JWT payload without verifying it.
     *
     * <p>Used only to read {@code exp} from a token the SDK just received over TLS; the API
     * verifies every token itself.
     *
     * @return the claims, or an empty object
     */
    public static ObjectNode jwtClaims(String token) {
        try {
            String[] parts = token.split("\\.");
            byte[] payload = Base64.getUrlDecoder().decode(stripPadding(parts[1]));
            JsonNode claims = MAPPER.readTree(payload);
            if (claims != null && claims.isObject()) {
                return (ObjectNode) claims;
            }
        } catch (RuntimeException | IOException e) {
            // Not a JWT.
        }
        return MAPPER.createObjectNode();
    }

    private static String stripPadding(String value) {
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == '=') {
            end--;
        }
        return value.substring(0, end);
    }
}
