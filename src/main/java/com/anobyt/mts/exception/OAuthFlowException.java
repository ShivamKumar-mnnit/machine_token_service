package com.anobyt.mts.exception;

/**
 * Failure during a browser-based OAuth callback. Instead of a JSON error, the user is redirected
 * back to the frontend with {@code ?error=<code>}.
 */
public class OAuthFlowException extends RuntimeException {

    private final String code;

    public OAuthFlowException(String code, String message) {
        super(message);
        this.code = code;
    }

    public OAuthFlowException(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
