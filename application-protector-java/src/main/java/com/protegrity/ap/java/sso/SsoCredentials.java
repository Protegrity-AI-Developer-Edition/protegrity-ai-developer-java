package com.protegrity.ap.java.sso;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.protegrity.ap.java.config.Env;

/**
 * SSO credentials written by {@code pty auth login}: {@code ~/.protegrity/credentials.json}
 * (or {@code PTY_CREDENTIALS_FILE}).
 *
 * <p>The file format is shared with the Python SDK. Only {@code pty auth login} / {@code logout}
 * (Python package) write it; the Java SDK only reads it.
 *
 * @since 1.2.0
 */
public final class SsoCredentials {

    /** Supported {@code schema_version}. */
    public static final int SCHEMA_VERSION = 1;
    private static final String USER_HOME = "user.home";

    /** Fields that must be present as non-empty strings. */
    public static final List<String> REQUIRED_FIELDS = List.of(
        "cognito_domain",
        "client_id",
        "protect_host",
        "provider",
        "refresh_token",
        "api_key",
        "obtained_at",
        "refresh_expires_at"
    );

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Map<String, String> fields;

    /**
     * @param fields the credential fields (see {@link #REQUIRED_FIELDS})
     */
    public SsoCredentials(Map<String, String> fields) {
        this.fields = Collections.unmodifiableMap(new LinkedHashMap<>(fields));
    }

    public String get(String field) {
        return fields.get(field);
    }

    public String cognitoDomain() {
        return fields.get("cognito_domain");
    }

    public String clientId() {
        return fields.get("client_id");
    }

    public String protectHost() {
        return fields.get("protect_host");
    }

    public String refreshToken() {
        return fields.get("refresh_token");
    }

    public String apiKey() {
        return fields.get("api_key");
    }

    // ------------------------------------------------------------------ file store

    /** The credentials file path ({@code PTY_CREDENTIALS_FILE} overrides the default). */
    public static Path path() {
        String custom = Env.getNonEmpty("PTY_CREDENTIALS_FILE");
        if (custom != null) {
            return expandUser(custom);
        }
        return Paths.get(System.getProperty(USER_HOME), ".protegrity", "credentials.json");
    }

    private static Path expandUser(String value) {
        if (value.equals("~")) {
            return Paths.get(System.getProperty(USER_HOME));
        }
        if (value.startsWith("~/") || value.startsWith("~\\")) {
            return Paths.get(System.getProperty(USER_HOME), value.substring(2));
        }
        return Paths.get(value);
    }

    static boolean isPosix(Path path) {
        Path probe = path.toAbsolutePath();
        return probe.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    static boolean isOwnerOnly(Path path) throws IOException {
        if (!isPosix(path)) {
            // No POSIX bits on Windows; rely on the per-user ACL of %USERPROFILE%.
            return true;
        }
        Set<PosixFilePermission> perms = Files.getPosixFilePermissions(path);
        for (PosixFilePermission p : perms) {
            if (p.name().startsWith("GROUP_") || p.name().startsWith("OTHERS_")) {
                return false;
            }
        }
        return true;
    }

    /**
     * Read and validate the credentials file at {@link #path()}.
     *
     * @return the credentials, or {@code null} if the file does not exist
     * @throws CredentialsException if the file is insecure, unreadable or not a supported version
     */
    public static SsoCredentials load() throws CredentialsException {
        return load(path());
    }

    /**
     * Read and validate a credentials file.
     *
     * @param path file to read
     * @return the credentials, or {@code null} if the file does not exist
     * @throws CredentialsException if the file is insecure, unreadable or not a supported version
     */
    public static SsoCredentials load(Path path) throws CredentialsException {
        if (!Files.isRegularFile(path)) {
            return null;
        }
        checkOwnerOnly(path);
        JsonNode data = readObject(path);
        checkSchemaVersion(path, data);
        return new SsoCredentials(requiredFields(path, data));
    }

    private static void checkOwnerOnly(Path path) throws CredentialsException {
        try {
            if (!isOwnerOnly(path)) {
                throw new CredentialsException("Refusing to read " + path
                    + ": it is readable by other users. Run: chmod 600 " + path);
            }
        } catch (IOException e) {
            throw unreadable(path, e);
        }
    }

    private static JsonNode readObject(Path path) throws CredentialsException {
        JsonNode data;
        try {
            data = MAPPER.readTree(Files.readAllBytes(path));
        } catch (IOException e) {
            throw unreadable(path, e);
        }
        if (data == null || !data.isObject()) {
            throw new CredentialsException(path + " is not a credentials file. Run `pty auth login`.");
        }
        return data;
    }

    private static CredentialsException unreadable(Path path, IOException e) {
        return new CredentialsException("Cannot read " + path + ": " + e.getMessage()
            + ". Run `pty auth login` to sign in again.");
    }

    private static void checkSchemaVersion(Path path, JsonNode data) throws CredentialsException {
        JsonNode version = data.get("schema_version");
        if (version == null || !version.isIntegralNumber() || version.asInt() != SCHEMA_VERSION) {
            throw new CredentialsException(path + " has an unsupported schema_version ("
                + (version == null ? "None" : version.toString())
                + "). Upgrade the SDK or run `pty auth login`.");
        }
    }

    private static Map<String, String> requiredFields(Path path, JsonNode data) throws CredentialsException {
        List<String> missing = new ArrayList<>();
        Map<String, String> fields = new LinkedHashMap<>();
        for (String key : REQUIRED_FIELDS) {
            JsonNode value = data.get(key);
            if (value == null || !value.isTextual() || value.asText().isEmpty()) {
                missing.add(key);
            } else {
                fields.put(key, value.asText());
            }
        }
        if (!missing.isEmpty()) {
            throw new CredentialsException(path + " is missing " + String.join(", ", missing)
                + ". Run `pty auth login`.");
        }
        return fields;
    }
}
