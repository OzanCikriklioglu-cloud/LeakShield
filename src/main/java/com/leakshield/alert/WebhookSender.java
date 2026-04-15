package com.leakshield.alert;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Delivers alert payloads to webhook URLs with HMAC-SHA256 signing.
 *
 * Every webhook request includes:
 *   X-LeakShield-Signature: sha256={hmac_hex}
 *
 * The recipient can verify the signature using the shared webhook secret
 * to confirm the alert originates from LeakShield and has not been tampered with.
 */
@Component
public class WebhookSender {

    private static final Logger log = LoggerFactory.getLogger(WebhookSender.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final WebClient alertWebClient;
    private final String signingSecret;

    public WebhookSender(
            WebClient alertWebClient,
            @Value("${leakshield.webhook.signing-secret}") String signingSecret
    ) {
        this.alertWebClient = alertWebClient;
        this.signingSecret = signingSecret;
    }

    /**
     * Send a signed webhook to the given URL.
     *
     * @param url     the webhook destination
     * @param payload the alert payload to deliver
     * @return {@code true} on success (2xx response), {@code false} on failure
     */
    public Mono<Boolean> send(String url, Map<String, Object> payload) {
        String jsonPayload;
        try {
            jsonPayload = MAPPER.writeValueAsString(payload);
        } catch (JsonProcessingException e) {
            log.error("Failed to serialize alert payload: {}", e.getMessage());
            return Mono.just(false);
        }

        String signature = computeSignature(jsonPayload);

        return alertWebClient.post()
                .uri(url)
                .header("Content-Type", "application/json")
                .header("X-LeakShield-Signature", "sha256=" + signature)
                .header("User-Agent", "LeakShield/1.0")
                .bodyValue(jsonPayload)
                .exchangeToMono(response -> {
                    if (response.statusCode().is2xxSuccessful()) {
                        log.info("Alert delivered to {}", url);
                        return Mono.just(true);
                    }
                    log.warn("Alert delivery failed: {} returned {}", url, response.statusCode());
                    return Mono.just(false);
                })
                .onErrorResume(e -> {
                    log.warn("Alert delivery error for {}: {}", url, e.getMessage());
                    return Mono.just(false);
                });
    }

    private String computeSignature(String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(signingSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] hmac = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hmac.length * 2);
            for (byte b : hmac) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new RuntimeException("Failed to compute HMAC-SHA256 signature", e);
        }
    }
}
