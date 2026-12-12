package com.anobyt.mts.service.email;

import com.anobyt.mts.entity.OtpPurpose;

import java.time.Duration;

final class EmailTemplates {

    private EmailTemplates() {
    }

    static String otpSubject(OtpPurpose purpose) {
        return switch (purpose) {
            case SIGNUP -> "Verify your email address";
            case LOGIN -> "Your login code";
            case PASSWORD_RESET -> "Your password reset code";
        };
    }

    static String otpBody(OtpPurpose purpose, String code, Duration validFor) {
        String action = switch (purpose) {
            case SIGNUP -> "verify your email and finish creating your account";
            case LOGIN -> "sign in to your account";
            case PASSWORD_RESET -> "reset your password";
        };
        return """
                Your code to %s is:

                    %s

                This code expires in %d minutes. Never share it with anyone.
                If you did not request this, you can safely ignore this email.
                """.formatted(action, code, Math.max(1, validFor.toMinutes()));
    }

    static String noReplyFooter() {
        return """

                --
                This is an automated message sent from a no-reply address. Please do not reply to this email.
                """;
    }

    static String passwordChangedSubject() {
        return "Your password was changed";
    }

    static String passwordChangedBody(String name) {
        return """
                Hi %s,

                The password for your account was just changed and you have been signed out of all devices.
                If you did not make this change, reset your password immediately and contact support.
                """.formatted(name == null ? "there" : name);
    }
}
