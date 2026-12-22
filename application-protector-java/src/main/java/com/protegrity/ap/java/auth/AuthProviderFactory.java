package com.protegrity.ap.java.auth;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.protegrity.ap.java.config.Env;
import com.protegrity.ap.java.config.SDKConfig;
import com.protegrity.ap.java.sso.CredentialsException;
import com.protegrity.ap.java.sso.DeHosts;
import com.protegrity.ap.java.sso.SsoCredentials;

/**
 * Factory for creating the appropriate AuthProvider based on configuration.
 *
 * @since 1.1.0
 */
public class AuthProviderFactory {

    private static final Map<String, Class<? extends AuthProvider>> REGISTRY = Map.of(
        "cognito", CognitoAuthProvider.class,
        "sso", SSOAuthProvider.class,
        "aws_iam", AWSIAMAuthProvider.class,
        "bearer_token", BearerTokenAuthProvider.class,
        "none", NoneAuthProvider.class,
        "mtls", MTLSAuthProvider.class
    );

    /**
     * Create and initialize an auth provider based on the specified mode.
     *
     * @param authMode the authentication mode string
     * @return initialized AuthProvider instance
     * @throws AuthenticationException if the mode is unknown or initialization fails
     */
    public static AuthProvider create(String authMode) throws AuthenticationException {
        Class<? extends AuthProvider> providerClass = REGISTRY.get(authMode);
        if (providerClass == null) {
            throw new AuthenticationException("Unknown auth mode: " + authMode
                + ". Supported modes: " + REGISTRY.keySet());
        }

        try {
            AuthProvider provider = providerClass.getDeclaredConstructor().newInstance();
            provider.initialize();
            return provider;
        } catch (AuthenticationException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthenticationException(
                "Failed to create auth provider for mode '" + authMode + "': " + e.getMessage(), e);
        }
    }

    private static final List<String> LEGACY_TRIO = List.of(
        "DEV_EDITION_EMAIL", "DEV_EDITION_PASSWORD", "DEV_EDITION_API_KEY");

    /**
     * Auto-detect the auth mode from environment variables, the config file and the
     * {@code pty auth login} credentials file.
     *
     * @return the detected auth mode string
     * @throws AuthenticationException if mode cannot be determined
     * @see #detectAuthMode(SDKConfig)
     */
    public static String detectAuthMode() throws AuthenticationException {
        return detectAuthMode(SDKConfig.load());
    }

    /**
     * Auto-detect the auth mode.
     *
     * <p>Detection order:
     * <ol>
     *   <li>PTY_AUTH_MODE env var (explicit)</li>
     *   <li>All three DEV_EDITION_* vars with a Team Edition host, or with PTY_CP_HOST + AWS creds
     *       → conflicting-credentials error</li>
     *   <li>No Team Edition host and only part of DEV_EDITION_EMAIL / _PASSWORD / _API_KEY set
     *       → error (with a Team Edition host, a partial set is ignored)</li>
     *   <li>All three DEV_EDITION_* vars present → cognito (legacy email/password sign-in)</li>
     *   <li>PTY_CP_HOST + AWS creds → aws_iam (static token / token endpoint → bearer_token,
     *       client cert → mtls)</li>
     *   <li>No Team Edition host and a {@code pty auth login} credentials file → sso</li>
     *   <li>Otherwise → error</li>
     * </ol>
     *
     * @param config resolved SDK configuration (its {@code protect_host} decides whether the
     *               SSO credentials may be used)
     * @return the detected auth mode string
     * @throws AuthenticationException if mode cannot be determined
     */
    public static String detectAuthMode(SDKConfig config) throws AuthenticationException {
        String explicit = Env.get("PTY_AUTH_MODE");
        boolean hasDeVars = Env.get("DEV_EDITION_EMAIL") != null
            && Env.get("DEV_EDITION_PASSWORD") != null
            && Env.get("DEV_EDITION_API_KEY") != null;
        boolean hasAwsCreds = Env.get("AWS_ACCESS_KEY_ID") != null
            || Env.get("AWS_PROFILE") != null;
        String host = Env.get("PTY_CP_HOST");
        boolean hasTeHost = host != null && !host.isEmpty();

        rejectAwsIamWithoutHost(explicit, hasDeVars, hasTeHost);

        warnAboutLeftoverVariables(explicit, hasDeVars, hasAwsCreds, hasTeHost);

        rejectConflictingCredentials(config, explicit, hasDeVars, hasAwsCreds, hasTeHost);

        if (explicit != null && !explicit.isEmpty()) {
            return explicit;
        }

        // A Team Edition host takes precedence over the legacy variables
        if (teamEditionHost(config) == null) {
            checkLegacyTrio();
        }

        // Legacy DE vars present → cognito
        if (hasDeVars) {
            return "cognito";
        }

        String inferred = inferTeamEditionMode(hasTeHost, hasAwsCreds);
        if (inferred != null) {
            return inferred;
        }

        // `pty auth login` credentials, never for a Team Edition host
        if (loadSsoCredentials(config, false) != null) {
            return "sso";
        }

        if (hasTeHost) {
            throw new AuthenticationException(
                "PTY_CP_HOST is set but no auth credentials found. "
                + "Set PTY_AUTH_MODE explicitly or provide appropriate credentials.");
        }

        throw new AuthenticationException(
            "Cannot determine auth mode. Run `pty auth login` (Developer Edition), "
            + "provide DEV_EDITION_* variables, or set PTY_CP_HOST and PTY_AUTH_MODE (Team Edition).");
    }

    /** Explicit aws_iam needs a Team Edition host. */
    private static void rejectAwsIamWithoutHost(String explicit, boolean hasDeVars, boolean hasTeHost)
            throws AuthenticationException {
        if (!"aws_iam".equals(explicit) || hasTeHost) {
            return;
        }
        String msg = "PTY_AUTH_MODE=aws_iam but PTY_CP_HOST is not set. "
            + "The SDK cannot use SigV4 without a Team Edition endpoint. ";
        if (hasDeVars) {
            msg += "To use Developer Edition, unset: PTY_AUTH_MODE, AWS_ACCESS_KEY_ID, "
                + "AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE";
        } else {
            msg += "Set PTY_CP_HOST to your Team Edition endpoint.";
        }
        throw new AuthenticationException(msg);
    }

    /**
     * DE credentials together with TE credentials or a Team Edition host, without an explicit mode.
     * A Team Edition host requires a Team Edition mode, so never fall back to cognito.
     */
    private static void rejectConflictingCredentials(SDKConfig config, String explicit, boolean hasDeVars,
            boolean hasAwsCreds, boolean hasTeHost) throws AuthenticationException {
        if (explicit == null && hasDeVars && ((hasAwsCreds && hasTeHost) || teamEditionHost(config) != null)) {
            throw new AuthenticationException(
                "Conflicting credentials: both DEV_EDITION_* and AWS/PTY_CP_HOST variables are set. "
                + "To use Team Edition, unset: DEV_EDITION_EMAIL, DEV_EDITION_PASSWORD, DEV_EDITION_API_KEY. "
                + "To use Developer Edition, unset: PTY_CP_HOST, AWS_ACCESS_KEY_ID, "
                + "AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE.");
        }
    }

    private static void warnAboutLeftoverVariables(String explicit, boolean hasDeVars,
            boolean hasAwsCreds, boolean hasTeHost) {
        // Explicit aws_iam but DE vars also present (leftover from previous session)
        if ("aws_iam".equals(explicit) && hasTeHost && hasDeVars) {
            System.err.println("WARNING: PTY_AUTH_MODE=aws_iam but Developer Edition variables are also set "
                + "(DEV_EDITION_*). These will be ignored. "
                + "To silence this warning, unset: DEV_EDITION_EMAIL, "
                + "DEV_EDITION_PASSWORD, DEV_EDITION_API_KEY.");
        }

        // Explicit cognito but TE vars also present (leftover from previous session)
        if ("cognito".equals(explicit) && hasAwsCreds && hasTeHost) {
            System.err.println("WARNING: PTY_AUTH_MODE=cognito but Team Edition variables are also set "
                + "(PTY_CP_HOST, AWS credentials). These will be ignored. "
                + "To silence this warning, unset: PTY_CP_HOST, AWS_ACCESS_KEY_ID, "
                + "AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE.");
        }
    }

    /** The Team Edition mode implied by the environment, or null if none is. */
    private static String inferTeamEditionMode(boolean hasTeHost, boolean hasAwsCreds) {
        if (!hasTeHost) {
            return null;
        }
        if (hasAwsCreds) {
            return "aws_iam";
        }
        if (Env.get("PTY_STATIC_TOKEN") != null || Env.get("PTY_TOKEN_ENDPOINT") != null) {
            return "bearer_token";
        }
        if (Env.get("PTY_CLIENT_CERT") != null) {
            return "mtls";
        }
        return null;
    }

    /**
     * Raise if only part of the legacy DEV_EDITION_* credential set is present, so a leftover
     * variable cannot silently change accounts. DEV_EDITION_HOST is not a credential. Any partial
     * set, including email + password without the API key, is an error.
     */
    static void checkLegacyTrio() throws AuthenticationException {
        List<String> present = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        for (String name : LEGACY_TRIO) {
            if (Env.getNonEmpty(name) != null) {
                present.add(name);
            } else {
                missing.add(name);
            }
        }
        if (present.isEmpty() || missing.isEmpty()) {
            return;
        }
        throw new AuthenticationException("Incomplete Developer Edition credentials: "
            + String.join(", ", present) + " set but " + String.join(", ", missing)
            + " missing. Set all three, or unset them and run `pty auth login` to sign in with SSO.");
    }

    /**
     * The configured protect host if it is a Team Edition (non-Developer Edition) host, else null.
     *
     * @param config resolved SDK configuration ({@code PTY_CP_HOST} or {@code protect_host} in the config file)
     * @return the Team Edition host, or {@code null}
     */
    public static String teamEditionHost(SDKConfig config) {
        String host = config.get("protect_host");
        return host != null && !host.isEmpty() && !DeHosts.isDeHost(host) ? host : null;
    }

    /**
     * Load the {@code pty auth login} credentials when they may be used. Never loads them for a
     * Team Edition host. A file that exists but is insecure, corrupt or of an unknown version is
     * an error, not a silent skip.
     *
     * @param config   resolved SDK configuration
     * @param explicit true when {@code PTY_AUTH_MODE=sso}: a Team Edition host or a missing file
     *                 is then an error
     * @return the credentials, or {@code null} if they cannot be used and {@code explicit} is false
     * @throws AuthenticationException if the credentials cannot be used
     */
    public static SsoCredentials loadSsoCredentials(SDKConfig config, boolean explicit)
            throws AuthenticationException {
        String teHost = teamEditionHost(config);
        if (teHost != null) {
            if (explicit) {
                throw new AuthenticationException("PTY_AUTH_MODE=sso cannot be used with the Team Edition host "
                    + teHost + ". Unset PTY_CP_HOST to use Developer Edition, or choose a Team Edition auth mode.");
            }
            return null;
        }
        SsoCredentials creds;
        try {
            creds = SsoCredentials.load();
        } catch (CredentialsException e) {
            throw new AuthenticationException(e.getMessage());
        }
        if (creds == null && explicit) {
            throw new AuthenticationException("PTY_AUTH_MODE=sso but no credentials file was found at "
                + SsoCredentials.path() + ". Run `pty auth login`.");
        }
        return creds;
    }
}
