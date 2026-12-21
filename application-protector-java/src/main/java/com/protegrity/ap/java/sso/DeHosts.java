package com.protegrity.ap.java.sso;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

import com.protegrity.ap.java.config.Env;

/**
 * Developer Edition API hosts the SDK may send SSO credentials to.
 *
 * <p>The production host, plus {@code DEV_EDITION_HOST} when set (non-production environments).
 *
 * @since 1.2.0
 */
public final class DeHosts {

    /** Production Developer Edition API host. */
    public static final String PRODUCTION_HOST = "api.developer-edition.protegrity.com";

    private DeHosts() {
    }

    /** Lower-case host of a URL or bare host name, or {@code ""}. */
    public static String hostOf(String value) {
        String v = value == null ? "" : value.trim();
        if (v.isEmpty()) {
            return "";
        }
        if (!v.contains("://")) {
            v = "https://" + v;
        }
        try {
            String host = new URI(v).getHost();
            return host == null ? "" : host.toLowerCase(Locale.ROOT);
        } catch (URISyntaxException e) {
            return "";
        }
    }

    /** The production host plus {@code DEV_EDITION_HOST} when set. */
    public static Set<String> allowedHosts() {
        Set<String> hosts = new LinkedHashSet<>();
        hosts.add(PRODUCTION_HOST);
        String extra = hostOf(Env.get("DEV_EDITION_HOST"));
        if (!extra.isEmpty()) {
            hosts.add(extra);
        }
        return Collections.unmodifiableSet(hosts);
    }

    /** True if the host of {@code value} (a URL or bare host name) is a Developer Edition host. */
    public static boolean isDeHost(String value) {
        return value != null && !value.isEmpty() && allowedHosts().contains(hostOf(value));
    }

    /**
     * Return {@code https://<host>} if {@code value} is a bare https origin (no port, path,
     * query, fragment or user info) on an allowed host, else {@code null}.
     */
    public static String baseUrl(String value) {
        String host = httpsOriginHost(value);
        return host != null && allowedHosts().contains(host) ? "https://" + host : null;
    }

    /**
     * Return the lower-case host if {@code value} is a bare https origin with no port, path,
     * query, fragment or user info, else {@code null}. Does not check the allowlist.
     */
    public static String httpsOriginHost(String value) {
        URI uri = parse(value);
        if (uri == null || !"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getPort() != -1
                || !isEmptyPath(uri.getRawPath())
                || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            return null;
        }
        return uri.getHost().toLowerCase(Locale.ROOT);
    }

    static URI parse(String value) {
        if (value == null) {
            return null;
        }
        try {
            return new URI(value.trim());
        } catch (URISyntaxException e) {
            return null;
        }
    }

    static boolean isEmptyPath(String path) {
        return path == null || path.isEmpty() || "/".equals(path);
    }
}
