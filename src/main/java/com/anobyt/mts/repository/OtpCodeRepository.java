package com.anobyt.mts.repository;

import com.anobyt.mts.entity.OtpCode;
import com.anobyt.mts.entity.OtpPurpose;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;
import java.util.UUID;

public interface OtpCodeRepository extends MongoRepository<OtpCode, UUID> {

    Optional<OtpCode> findFirstByEmailAndPurposeOrderByCreatedAtDesc(String email, OtpPurpose purpose);
}
