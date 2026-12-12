package com.anobyt.mts.repository;

import com.anobyt.mts.entity.OneTimeToken;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.UUID;

public interface OneTimeTokenRepository extends MongoRepository<OneTimeToken, UUID> {
}
