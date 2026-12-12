package com.anobyt.mts;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.entity.OtpPurpose;
import com.anobyt.mts.service.email.SmtpEmailService;
import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.javamail.JavaMailSender;

import java.time.Duration;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class SmtpEmailServiceTest {

    @Test
    void otpEmailIsSentFromNoReplySenderAndMarkedAutomated() throws Exception {
        JavaMailSender sender = mock(JavaMailSender.class);
        when(sender.createMimeMessage()).thenReturn(new MimeMessage(Session.getInstance(new Properties())));
        AppProperties props = new AppProperties(null, null, null, null, null, null, null,
                new AppProperties.Mail("smtp", "anobyt@anobyt.in", "Anobyt"));

        new SmtpEmailService(sender, props).sendOtp("user@example.com", OtpPurpose.LOGIN, "123456", Duration.ofMinutes(10));

        ArgumentCaptor<MimeMessage> captor = ArgumentCaptor.forClass(MimeMessage.class);
        verify(sender).send(captor.capture());
        MimeMessage msg = captor.getValue();
        InternetAddress from = (InternetAddress) msg.getFrom()[0];
        assertThat(from.getAddress()).isEqualTo("anobyt@anobyt.in");
        assertThat(from.getPersonal()).isEqualTo("Anobyt");
        assertThat(msg.getHeader("Auto-Submitted")[0]).isEqualTo("auto-generated");
        assertThat(msg.getSubject()).isEqualTo("Your login code");
        assertThat((String) msg.getContent()).contains("123456").contains("Please do not reply");
    }
}
