package com.protegrity.ap.java.sso;

import java.io.IOException;
import java.util.Map;

/**
 * Minimal HTTP client for the SSO token refresh. Never follows redirects.
 *
 * @since 1.2.0
 */
public interface HttpTransport {

    /**
     * POST a request body.
     *
     * @param url            absolute URL
     * @param headers        request headers
     * @param body           request body
     * @param timeoutSeconds connect and read timeout
     * @return the response
     * @throws IOException on a network error
     */
    Response post(String url, Map<String, String> headers, String body, int timeoutSeconds)
        throws IOException;

    /** An HTTP response with a text body. */
    final class Response {
        private final int status;
        private final String body;

        public Response(int status, String body) {
            this.status = status;
            this.body = body == null ? "" : body;
        }

        public int status() {
            return status;
        }

        public String body() {
            return body;
        }
    }
}
