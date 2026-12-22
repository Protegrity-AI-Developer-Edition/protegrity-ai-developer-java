package com.protegrity.ap.java.auth;

import java.io.IOException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.protegrity.ap.java.config.SDKConfig;
import com.protegrity.ap.java.sso.ApacheHttpTransport;
import com.protegrity.ap.java.sso.DeHosts;
import com.protegrity.ap.java.sso.HttpTransport;
import com.protegrity.ap.java.sso.SsoCredentials;
import com.protegrity.ap.java.sso.TokenEndpoint;

/**
 * Developer Edition with credentials from {@code pty auth login}.
 *
 * <p>Exchanges the stored refresh token for an ID token, keeps it in memory and refreshes it
 * shortly before it expires. Never writes the credentials file. Sends the same headers as
 * {@link CognitoAuthProvider}. Credentials are sent only to Developer Edition hosts.
 *
 * @since 1.2.0
 */
public class SSOAuthProvider implements AuthProvider {

    static final String EXPIRED_MESSAGE = "Your sign-in expired. Run `pty auth login`.";
    static final long REFRESH_MARGIN_SECONDS = 300;
    static final long REFRESH_JITTER_SECONDS = 120;
    static final long MIN_REFRESH_SECONDS = 30;
    // A new API key is rejected with 403 {"message":"Forbidden"} for up to ~90 s after it is
    // created, so requests made just after `pty auth login` are resent until it works.
    static final long KEY_ACTIVATION_MILLIS = 120_000;
    static final long KEY_ACTIVATION_RETRY_MILLIS = 5_000;
    static final String KEY_ACTIVATION_NOTICE =
        "Your new API key is being activated. This can take up to 2 minutes; retrying…";
    // After a failed refresh, the same error is thrown for this long without contacting the
    // sign-in service, so callers that retry in a loop cannot trip its per-IP rate limit.
    static final long RETRY_AFTER_FAILURE_SECONDS = 30;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Object FAILURE_LOCK = new Object();
    private static String failedRefreshToken;
    private static String failureMessage;
    private static long retryAfterFailureNanos;

    /** Refreshing the session failed while sending a request. */
    public static class SessionRefreshException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public SessionRefreshException(String message) {
            super(message);
        }
    }

    private SsoCredentials creds;
    private String protectHost;
    private int timeoutSeconds;
    private final HttpTransport transport;
    private final LongSupplier nanoClock;
    private final boolean loadFromEnvironment;

    private String apiKey;
    private String jwtToken;
    private long refreshAtNanos;
    private long activationDeadlineMillis = Long.MIN_VALUE;
    private final AtomicBoolean activationNoticeShown = new AtomicBoolean();
    LongSupplier wallClockMillis = System::currentTimeMillis;

    /** Load the credentials file and SDK configuration in {@link #initialize()}. */
    public SSOAuthProvider() {
        this(new ApacheHttpTransport());
    }

    /** Like {@link #SSOAuthProvider()} with a given HTTP transport. For tests. */
    SSOAuthProvider(HttpTransport transport) {
        this.transport = transport;
        this.nanoClock = System::nanoTime;
        this.loadFromEnvironment = true;
    }

    /**
     * Use the given credentials.
     *
     * @param creds          credentials from {@code pty auth login}
     * @param protectHost    configured API host, or {@code null} to use the signed-in host
     * @param timeoutSeconds token endpoint timeout
     * @param transport      HTTP transport
     * @param nanoClock      monotonic clock in nanoseconds
     */
    public SSOAuthProvider(SsoCredentials creds, String protectHost, int timeoutSeconds,
                           HttpTransport transport, LongSupplier nanoClock) {
        this.creds = creds;
        this.protectHost = protectHost != null ? protectHost : hostFrom(creds);
        this.timeoutSeconds = timeoutSeconds > 0 ? timeoutSeconds : 30;
        this.transport = transport;
        this.nanoClock = nanoClock;
        this.loadFromEnvironment = false;
    }

    private void loadFromEnvironment() throws AuthenticationException {
        SDKConfig config = SDKConfig.load();
        creds = AuthProviderFactory.loadSsoCredentials(config, true);
        String configured = config.get("protect_host");
        protectHost = configured != null && !configured.isEmpty() ? configured : creds.protectHost();
        timeoutSeconds = config.getInt("request_timeout", 30);
        if (timeoutSeconds <= 0) {
            timeoutSeconds = 30;
        }
    }

    @Override
    public synchronized void initialize() throws AuthenticationException {
        if (loadFromEnvironment) {
            loadFromEnvironment();
        }
        if (creds == null) {
            throw new AuthenticationException("No SSO sign-in found. Run `pty auth login`.");
        }
        String stored = DeHosts.baseUrl(creds.protectHost());
        if (stored == null) {
            throw new AuthenticationException("The signed-in host " + creds.protectHost()
                + " is not an allowed Developer Edition host. For a test environment, set "
                + "DEV_EDITION_HOST to that host.");
        }
        if (!stored.equals(DeHosts.baseUrl(protectHost))) {
            throw new AuthenticationException("Your SSO sign-in is for " + stored
                + ", but the SDK is configured for " + protectHost
                + ". Unset PTY_CP_HOST, or run `pty auth login` for that environment.");
        }
        apiKey = creds.apiKey();
        protectHost = stored;
        activationDeadlineMillis = keyActivationDeadline();
        refresh();
    }

    private long keyActivationDeadline() {
        String obtained = creds.get("obtained_at");
        if (obtained == null) {
            return Long.MIN_VALUE;
        }
        long signedIn;
        try {
            signedIn = OffsetDateTime.parse(obtained).toInstant().toEpochMilli();
        } catch (DateTimeParseException e) {
            return Long.MIN_VALUE;
        }
        // Never wait longer than the window from now, even if obtained_at is in the future.
        return Math.min(signedIn, wallClockMillis.getAsLong()) + KEY_ACTIVATION_MILLIS;
    }

    @Override
    public long retryDelayMillis(int statusCode, String responseBody) {
        if (statusCode != 403 || activationDeadlineMillis == Long.MIN_VALUE || responseBody == null) {
            return 0;
        }
        try {
            JsonNode body = MAPPER.readTree(responseBody);
            JsonNode message = body == null ? null : body.get("message");
            if (message == null || !"Forbidden".equals(message.asText())) {
                return 0;
            }
        } catch (IOException e) {
            return 0;
        }
        long remaining = activationDeadlineMillis - wallClockMillis.getAsLong();
        if (remaining <= 0) {
            return 0;
        }
        if (activationNoticeShown.compareAndSet(false, true)) {
            // Printed to stderr on purpose (Sonar S106): this is a one-time message for the person at the
            // terminal, and it must appear even when the application has no logging backend configured.
            System.err.println(KEY_ACTIVATION_NOTICE); // NOSONAR S106 intentional user-facing notice
        }
        return Math.min(KEY_ACTIVATION_RETRY_MILLIS, remaining);
    }

    private static String hostFrom(SsoCredentials creds) {
        return creds != null ? creds.protectHost() : null;
    }

    private AuthenticationException failed(String message) {
        synchronized (FAILURE_LOCK) {
            failedRefreshToken = creds.refreshToken();
            failureMessage = message;
            retryAfterFailureNanos = nanoClock.getAsLong() + RETRY_AFTER_FAILURE_SECONDS * 1_000_000_000L;
        }
        return new AuthenticationException(message);
    }

    /** Forget the last refresh failure. For tests. */
    static void resetRefreshFailure() {
        synchronized (FAILURE_LOCK) {
            failedRefreshToken = null;
            failureMessage = null;
        }
    }

    private void refresh() throws AuthenticationException {
        synchronized (FAILURE_LOCK) {
            if (failedRefreshToken != null && failedRefreshToken.equals(creds.refreshToken())
                    && nanoClock.getAsLong() - retryAfterFailureNanos < 0) {
                throw new AuthenticationException(failureMessage);
            }
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("client_id", creds.clientId());
        form.put("refresh_token", creds.refreshToken());
        JsonNode tokens;
        try {
            tokens = TokenEndpoint.request(transport, creds.cognitoDomain(), form, timeoutSeconds);
        } catch (TokenEndpoint.TokenEndpointException e) {
            String error = e.getError();
            if ("invalid_grant".equals(error) || "unauthorized_client".equals(error)
                    || "invalid_client".equals(error)) {
                throw failed(EXPIRED_MESSAGE);
            }
            throw failed("Could not refresh your sign-in: " + e.getMessage());
        }
        JsonNode idToken = tokens.get("id_token");
        if (idToken == null || !idToken.isTextual() || idToken.asText().isEmpty()) {
            throw failed("Could not refresh your sign-in: no ID token returned.");
        }
        resetRefreshFailure();
        double lifetime;
        JsonNode expiresIn = tokens.get("expires_in");
        if (expiresIn != null && expiresIn.isNumber() && expiresIn.asDouble() > 0) {
            lifetime = expiresIn.asDouble();
        } else {
            JsonNode exp = TokenEndpoint.jwtClaims(idToken.asText()).get("exp");
            lifetime = exp != null && exp.isNumber()
                ? exp.asDouble() - System.currentTimeMillis() / 1000.0 : 3600;
        }
        // The jitter only spreads out when clients refresh their token so they do not all call the
        // sign-in service at once. It is not a secret, token or key, so a non-secure random generator
        // is fine here (Sonar S2245).
        double delay = lifetime - REFRESH_MARGIN_SECONDS
            - ThreadLocalRandom.current().nextDouble(0, REFRESH_JITTER_SECONDS); // NOSONAR S2245 scheduling jitter, not security
        jwtToken = idToken.asText();
        refreshAtNanos = nanoClock.getAsLong()
            + (long) (Math.max(MIN_REFRESH_SECONDS, delay) * 1_000_000_000L);
    }

    @Override
    public Map<String, String> authenticateRequest(String method, String url,
                                                   Map<String, String> headers, byte[] body) {
        String token;
        synchronized (this) {
            if (nanoClock.getAsLong() - refreshAtNanos >= 0) {
                try {
                    refresh();
                } catch (AuthenticationException e) {
                    throw new SessionRefreshException(e.getMessage());
                }
            }
            token = jwtToken;
        }
        headers.put("x-api-key", apiKey);
        headers.put("Authorization", "Bearer " + token);
        return headers;
    }

    @Override
    public String getAuthMode() {
        return "sso";
    }

    /** The signed-in Developer Edition API origin ({@code https://<host>}). */
    public String getProtectHost() {
        return protectHost;
    }

    public String getApiKey() {
        return apiKey;
    }
}
