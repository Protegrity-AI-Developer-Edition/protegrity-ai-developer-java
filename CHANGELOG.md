# Changelog

All notable changes to the Protegrity AI Developer Edition Java project will be documented in this file.

## [1.2.0] - 2026-12-22

### 🎉 Added
- **`sso` auth mode.** After `pty auth login` (the `pty` command from the Python SDK package, `protegrity-ai-developer-python`), `Protector.getProtector()` uses the saved credentials in `~/.protegrity/credentials.json` automatically. The Java SDK refreshes its session in memory before it expires and never writes the file. Credentials are sent only to the Developer Edition API host stored in the file, and the file is refused if it is readable by other users or has an unknown `schema_version`. If refreshing the sign-in fails, the same error is thrown for 30 seconds without contacting the sign-in service again, so code that retries `Protector.getProtector()` in a loop is not blocked by its rate limit.
- `PTY_CREDENTIALS_FILE` to point at a credentials file (CI and containers).
- **New API keys are waited for.** A new API key can be rejected with `403 Forbidden` for up to about 2 minutes. In `sso` mode, a request that gets this response within 2 minutes of `pty auth login` is resent every 5 seconds until it works, with one notice on stderr. Other `401`/`403` responses are returned as before. `AuthProvider` has a new default method, `retryDelayMillis`, which returns 0 (no resend).
- **Operating system certificates are trusted** for the SDK's HTTPS connections, in addition to the JDK's list, so networks with HTTPS inspection such as Zscaler work without a custom truststore. On macOS with Java 11–22 this includes certificates trusted by an administrator in the System keychain (read with Apple's `security` tool, applying the same trust rules as Java 23+). Only the SDK's own clients are affected; certificate and host name checks are unchanged. Opt out with `PTY_USE_SYSTEM_CERTS=0`; an explicit `javax.net.ssl.trustStore` / `trustStoreType` takes precedence. No new dependencies.

### 🔄 Changed
- Credential resolution without `PTY_AUTH_MODE`: `DEV_EDITION_*` credentials, then Team Edition credentials for `PTY_CP_HOST`, then the `pty auth login` file (never used for a Team Edition host). Without a Team Edition host, setting only some of `DEV_EDITION_EMAIL` / `DEV_EDITION_PASSWORD` / `DEV_EDITION_API_KEY` raises an error naming the missing variables. A Team Edition host takes precedence: a partial `DEV_EDITION_*` set is ignored, and the full set together with a Team Edition host is a conflicting-credentials error.
- `SDKConfig.isDeveloperEdition()`, and therefore usage statistics, follow the resolved auth mode: on for `sso` and `cognito`, off for Team Edition modes even if a stray `DEV_EDITION_*` variable is set. `PTY_STATS` still overrides.

---

## [1.1.0] - 2026-06-30

This release lets the same Application Protector Java code run against **Protegrity Team Edition / Cloud Protect** in addition to Developer Edition, with pluggable authentication, HTTP resilience, a Transform API, and local usage statistics to plan your migration.

### 🎉 Added

#### Team Edition / Cloud Protect connectivity
- Point the SDK at a Team Edition endpoint with `PTY_CP_HOST`; the existing protect/unprotect/find calls work unchanged against Cloud Protect.
- Connection settings can be supplied via environment variables or an optional `~/.protegrity/config.yaml` (env takes precedence over the file).

#### Pluggable authentication
- Five selectable auth modes via `PTY_AUTH_MODE`, auto-detected from the environment: `cognito` (Developer Edition default), `aws_iam` (SigV4), `bearer_token` (a static JWT, or one fetched via OAuth2 client-credentials), `mtls`, and `none`.
- `aws_iam` supports loading AWS credentials from the standard provider chain, including `export-credentials` style sources.

#### Transform API
- New transform operation for applying protection transforms through the Java SDK.

#### HTTP resilience
- Configurable request timeouts and automatic retries with exponential backoff on transient failures, surfaced through the SDK configuration.

#### Local usage statistics
- Per-operation counts are written to `~/.protegrity/stats.json` to help plan a Developer Edition → Team Edition migration.

### 🔐 Security
- **YAML config secret guard**: `static_token` and `client_secret` are read from `~/.protegrity/config.yaml` only when the file is `chmod 600` (owner-only, pgpass / SSH-style). If the file is group- or world-readable the secret keys are dropped at load time and an slf4j WARN is logged; non-secret keys still load. The POSIX permission check is skipped on Windows (`UnsupportedOperationException` is treated as secure).
- Early detection of conflicting environment-variable configurations to avoid ambiguous credential resolution.

### 📚 Documentation
- README now documents the Team Edition / Cloud Protect connection options (`PTY_CP_HOST`, `PTY_AUTH_MODE`, `PTY_STATIC_TOKEN`, ...) and the equivalent `~/.protegrity/config.yaml` format, including the `chmod 600` requirement for secret keys.
- Added a **Service Health** badge linking to the [Developer Edition status page](https://www.protegrity.com/developers/status).

---

## [1.0.0] - 2025-12-15

### 🎉 Initial release
- Java Application Protector wrapper for Protegrity AI Developer Edition with find, protect, unprotect, and redact workflows.
- Maven-based build published to Maven Central, with sample applications and integration tests.
