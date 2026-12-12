package com.anobyt.mts.service.email;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.entity.OtpPurpose;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.MailPreparationException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Sends OTP and security emails from the no-reply sender (app.mail.from). Messages are marked as
 * automated so mail clients and auto-responders (out-of-office etc.) don't reply to them.
 */
@Service
@ConditionalOnProperty(prefix = "app.mail", name = "mode", havingValue = "smtp")
public class SmtpEmailService implements EmailService {

    private final JavaMailSender mailSender;
    private final AppProperties.Mail config;

    public SmtpEmailService(JavaMailSender mailSender, AppProperties props) {
        this.mailSender = mailSender;
        this.config = props.mail();
    }

    @Override
    public void sendOtp(String to, OtpPurpose purpose, String code, Duration validFor) {
        send(to, EmailTemplates.otpSubject(purpose), EmailTemplates.otpBody(purpose, code, validFor));
    }

    @Override
    public void sendPasswordChanged(String to, String name) {
        send(to, EmailTemplates.passwordChangedSubject(), EmailTemplates.passwordChangedBody(name));
    }

    private void send(String to, String subject, String body) {
        MimeMessage message = mailSender.createMimeMessage();
        try {
            MimeMessageHelper helper = new MimeMessageHelper(message, false, StandardCharsets.UTF_8.name());
            helper.setFrom(config.from(), config.fromName());
            helper.setTo(to);
            helper.setSubject(subject);
            helper.setText(body + EmailTemplates.noReplyFooter(), false);
            // RFC 3834: automated message - suppress auto-replies.
            message.setHeader("Auto-Submitted", "auto-generated");
            message.setHeader("X-Auto-Response-Suppress", "All");
        } catch (MessagingException | UnsupportedEncodingException e) {
            throw new MailPreparationException("Could not build email", e);
        }
        mailSender.send(message);
    }
}
