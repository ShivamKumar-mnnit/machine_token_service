package com.anobyt.mts.service.email;

import com.anobyt.mts.entity.OtpPurpose;

import java.time.Duration;

public interface EmailService {

    void sendOtp(String to, OtpPurpose purpose, String code, Duration validFor);

    void sendPasswordChanged(String to, String name);
}
