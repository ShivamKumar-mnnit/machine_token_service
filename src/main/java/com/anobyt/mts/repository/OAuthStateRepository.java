package com.anobyt.mts.repository;

import com.anobyt.mts.entity.OAuthState;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.UUID;

public interface OAuthStateRepository extends MongoRepository<OAuthState, UUID> {
}
