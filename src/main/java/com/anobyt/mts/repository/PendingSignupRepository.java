package com.anobyt.mts.repository;

import com.anobyt.mts.entity.PendingSignup;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;
import java.util.UUID;

public interface PendingSignupRepository extends MongoRepository<PendingSignup, UUID> {

    Optional<PendingSignup> findByEmail(String email);
}
