package com.anobyt.mts.security;

import com.anobyt.mts.config.AppProperties;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;

@Configuration
public class JwtKeyConfig {

    private static final Logger log = LoggerFactory.getLogger(JwtKeyConfig.class);

    /** The RSA key pair used to sign (private) and verify (public) access tokens. */
    @Bean
    public RSAKey jwtSigningKey(AppProperties props) throws GeneralSecurityException, JOSEException {
        String pem = props.jwt().privateKey();
        RSAPublicKey publicKey;
        RSAPrivateCrtKey privateKey;

        if (pem == null || pem.isBlank()) {
            log.warn("JWT_PRIVATE_KEY is not set - generating an EPHEMERAL signing key. "
                    + "All tokens become invalid on restart. Do not run like this in production.");
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            var pair = generator.generateKeyPair();
            publicKey = (RSAPublicKey) pair.getPublic();
            privateKey = (RSAPrivateCrtKey) pair.getPrivate();
        } else {
            privateKey = parsePkcs8PrivateKey(pem);
            publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent()));
        }

        RSAKey key = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .build();
        String keyId = props.jwt().keyId();
        if (keyId == null || keyId.isBlank()) {
            keyId = key.computeThumbprint().toString();
        }
        return new RSAKey.Builder(key).keyID(keyId).build();
    }

    @Bean
    public JwtEncoder jwtEncoder(RSAKey jwtSigningKey) {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(jwtSigningKey)));
    }

    /**
     * Accepts a PKCS#8 PEM ("-----BEGIN PRIVATE KEY-----"). Literal "\n" sequences are tolerated so the
     * key can be pasted into a single-line environment variable.
     */
    static RSAPrivateCrtKey parsePkcs8PrivateKey(String pem) throws GeneralSecurityException {
        if (pem.contains("BEGIN RSA PRIVATE KEY")) {
            throw new IllegalStateException("JWT_PRIVATE_KEY must be PKCS#8 (BEGIN PRIVATE KEY). Convert with: "
                    + "openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem");
        }
        String base64 = pem.replace("\\n", "\n")
                .replaceAll("-----(BEGIN|END) PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(base64);
        return (RSAPrivateCrtKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }
}
