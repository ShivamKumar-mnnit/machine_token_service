package com.anobyt.mts;

import de.flapdoodle.embed.mongo.commands.ServerAddress;
import de.flapdoodle.embed.mongo.distribution.Version;
import de.flapdoodle.embed.mongo.transitions.Mongod;
import de.flapdoodle.embed.mongo.transitions.RunningMongodProcess;
import de.flapdoodle.reverse.TransitionWalker;
import org.springframework.test.context.DynamicPropertyRegistry;

/**
 * One embedded MongoDB for the whole test run. Tests point Spring at it via @DynamicPropertySource,
 * which overrides MONGODB_URI from .env so tests can never touch the real Atlas database.
 */
final class EmbeddedMongo {

    private static TransitionWalker.ReachedState<RunningMongodProcess> running;

    private EmbeddedMongo() {
    }

    static synchronized String uri() {
        if (running == null) {
            running = Mongod.instance().start(Version.Main.V7_0);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> running.close()));
        }
        ServerAddress address = running.current().getServerAddress();
        return "mongodb://" + address.getHost() + ":" + address.getPort();
    }

    static void register(DynamicPropertyRegistry registry) {
        registry.add("spring.data.mongodb.uri", EmbeddedMongo::uri);
        registry.add("spring.data.mongodb.database", () -> "mts_test");
    }
}
