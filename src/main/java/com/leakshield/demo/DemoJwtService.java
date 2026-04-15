package com.leakshield.demo;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.stereotype.Component;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class DemoJwtService {

    private final RSAKey rsaKey;

    public DemoJwtService() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            this.rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey(keyPair.getPrivate())
                    .algorithm(JWSAlgorithm.RS256)
                    .keyID(UUID.randomUUID().toString())
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to initialize demo JWT key pair", e);
        }
    }

    public RSAPublicKey publicKey() {
        try {
            return rsaKey.toRSAPublicKey();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to read demo JWT public key", e);
        }
    }

    public Map<String, Object> jwkSet() {
        return new JWKSet(rsaKey.toPublicJWK()).toJSONObject();
    }

    public DemoToken issueToken(String subject, List<String> roles, Duration ttl) {
        try {
            OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
            OffsetDateTime expiresAt = now.plus(ttl);

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer("http://localhost:8080")
                    .subject(subject)
                    .audience("leakshield-demo")
                    .issueTime(Date.from(now.toInstant()))
                    .expirationTime(Date.from(expiresAt.toInstant()))
                    .claim("roles", roles)
                    .claim("scope", "proxy.read incidents.read")
                    .build();

            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .type(JOSEObjectType.JWT)
                            .keyID(rsaKey.getKeyID())
                            .build(),
                    claims
            );
            jwt.sign(new RSASSASigner(rsaKey.toPrivateKey()));

            return new DemoToken(
                    jwt.serialize(),
                    expiresAt,
                    "Bearer " + jwt.serialize()
            );
        } catch (Exception e) {
            throw new IllegalStateException("Unable to mint demo JWT", e);
        }
    }

    public record DemoToken(
            String accessToken,
            OffsetDateTime expiresAt,
            String authorizationHeader
    ) {}
}
