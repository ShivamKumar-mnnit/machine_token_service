package com.anobyt.mts.util;

import jakarta.servlet.http.HttpServletRequest;

/** Request metadata recorded with refresh-token sessions. */
public record ClientInfo(String userAgent, String ipAddress) {

    public static ClientInfo from(HttpServletRequest request) {
        return new ClientInfo(truncate(request.getHeader("User-Agent"), 512), truncate(request.getRemoteAddr(), 64));
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
