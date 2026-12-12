package com.anobyt.mts.config;

import com.anobyt.mts.entity.User;
import org.springframework.data.mongodb.core.mapping.event.AbstractMongoEventListener;
import org.springframework.data.mongodb.core.mapping.event.BeforeConvertEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;

/** Keeps {@code User.updatedAt} current on every save. */
@Component
public class MongoTimestampListener extends AbstractMongoEventListener<User> {

    @Override
    public void onBeforeConvert(BeforeConvertEvent<User> event) {
        event.getSource().setUpdatedAt(Instant.now());
    }
}
