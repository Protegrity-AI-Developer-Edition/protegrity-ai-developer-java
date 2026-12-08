package com.protegrity.ap.java.config;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

/**
 * Environment variable lookup used by the SDK's configuration and SSO code.
 *
 * <p>Reads {@link System#getenv(String)} by default. Tests can substitute a fixed set of
 * variables with {@link #setForTesting(Map)} because a JVM cannot change its own environment.
 *
 * @since 1.2.0
 */
public final class Env {

    private static final AtomicReference<Function<String, String>> SOURCE =
        new AtomicReference<>(System::getenv);

    private Env() {
    }

    /** Return the variable's value, or {@code null} if it is unset. */
    public static String get(String name) {
        return SOURCE.get().apply(name);
    }

    /** Return the variable's value, or {@code null} if it is unset or empty. */
    public static String getNonEmpty(String name) {
        String value = SOURCE.get().apply(name);
        return value == null || value.isEmpty() ? null : value;
    }

    /** Replace the environment with {@code vars}. For unit tests only. */
    public static void setForTesting(Map<String, String> vars) {
        Map<String, String> copy = new HashMap<>(vars);
        SOURCE.set(copy::get);
    }

    /** Restore {@link System#getenv(String)}. */
    public static void reset() {
        SOURCE.set(System::getenv);
    }
}
