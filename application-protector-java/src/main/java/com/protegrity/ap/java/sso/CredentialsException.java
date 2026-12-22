package com.protegrity.ap.java.sso;

/**
 * The credentials file exists but cannot be used.
 *
 * @since 1.2.0
 */
public class CredentialsException extends Exception {

    private static final long serialVersionUID = 1L;

    public CredentialsException(String message) {
        super(message);
    }
}
