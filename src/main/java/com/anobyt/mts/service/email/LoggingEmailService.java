package com.anobyt.mts.service.email;

import com.anobyt.mts.entity.OtpPurpose;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.time.Duration;

/** DEV ONLY: writes emails (including OTP codes) to the application log instead of sending them. */
@Service
@ConditionalOnProperty(prefix = "app.mail", name = "mode", havingValue = "log", matchIfMissing = true)
public class LoggingEmailService implements EmailService {

    private static final Logger log = LoggerFactory.getLogger(LoggingEmailService.class);

    public LoggingEmailService() {
        log.warn("MAIL_MODE=log: emails and OTP codes are written to the log and NOT sent. Use MAIL_MODE=smtp in real environments.");
    }

    @Override
    public void sendOtp(String to, OtpPurpose purpose, String code, Duration validFor) {
        log.info("[EMAIL] to={} subject=\"{}\"\n{}", to, EmailTemplates.otpSubject(purpose),
                EmailTemplates.otpBody(purpose, code, validFor) + EmailTemplates.noReplyFooter());
    }

    @Override
    public void sendPasswordChanged(String to, String name) {
        log.info("[EMAIL] to={} subject=\"{}\"\n{}", to, EmailTemplates.passwordChangedSubject(),
                EmailTemplates.passwordChangedBody(name) + EmailTemplates.noReplyFooter());
    }
}
