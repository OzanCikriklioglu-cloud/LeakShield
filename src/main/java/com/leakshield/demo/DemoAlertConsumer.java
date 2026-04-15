package com.leakshield.demo;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.leakshield.alert.WebhookSender;
import com.leakshield.config.RabbitConfig;
import com.leakshield.domain.Alert;
import com.leakshield.repository.AlertRepository;
import com.rabbitmq.client.Channel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class DemoAlertConsumer {

    private static final Logger log = LoggerFactory.getLogger(DemoAlertConsumer.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final WebhookSender webhookSender;
    private final AlertRepository alertRepository;
    private final DemoDeliveryStore deliveryStore;
    private final String defaultDestinationUrl;

    public DemoAlertConsumer(
            WebhookSender webhookSender,
            AlertRepository alertRepository,
            DemoDeliveryStore deliveryStore,
            @Value("${leakshield.demo.webhook-url:http://localhost:8080/demo/webhook-receiver}") String defaultDestinationUrl
    ) {
        this.webhookSender = webhookSender;
        this.alertRepository = alertRepository;
        this.deliveryStore = deliveryStore;
        this.defaultDestinationUrl = defaultDestinationUrl;
    }

    @RabbitListener(queues = RabbitConfig.IMMEDIATE_QUEUE)
    public void consume(Message message, Channel channel) throws IOException {
        long deliveryTag = message.getMessageProperties().getDeliveryTag();
        String queue = message.getMessageProperties().getConsumerQueue();

        try {
            Map<String, Object> payload = readPayload(message);
            int attempt = extractAttemptCount(message);
            payload.put("attempt", attempt);

            String destination = stringValue(payload.getOrDefault("destinationUrl", defaultDestinationUrl));
            String scenarioId = stringValue(payload.getOrDefault("scenarioId", "incident-alert"));
            String correlationId = stringValue(payload.getOrDefault("correlationId", "n/a"));

            boolean delivered = Boolean.TRUE.equals(webhookSender.send(destination, payload).block(Duration.ofSeconds(12)));
            if (delivered) {
                updateAlertOnSuccess(payload, attempt);
                deliveryStore.recordAttempt(new DemoDeliveryStore.DeliveryAttempt(
                        scenarioId,
                        correlationId,
                        destination,
                        "DELIVERED",
                        attempt,
                        queue,
                        "Webhook acknowledged by receiver",
                        OffsetDateTime.now()
                ));
                channel.basicAck(deliveryTag, false);
                return;
            }

            updateAlertOnFailure(payload, attempt, "Receiver returned non-2xx");
            deliveryStore.recordAttempt(new DemoDeliveryStore.DeliveryAttempt(
                    scenarioId,
                    correlationId,
                    destination,
                    "RETRYING",
                    attempt,
                    queue,
                    "Delivery failed and was dead-lettered for retry",
                    OffsetDateTime.now()
            ));
            channel.basicReject(deliveryTag, false);
        } catch (Exception e) {
            log.error("Webhook consumer failed: {}", e.getMessage(), e);
            channel.basicReject(deliveryTag, false);
        }
    }

    private Map<String, Object> readPayload(Message message) throws IOException {
        return MAPPER.readValue(message.getBody(), new TypeReference<>() {});
    }

    private int extractAttemptCount(Message message) {
        Object deathHeader = message.getMessageProperties().getHeaders().get("x-death");
        if (deathHeader instanceof List<?> deaths) {
            long total = deaths.stream()
                    .filter(Map.class::isInstance)
                    .map(Map.class::cast)
                    .mapToLong(entry -> ((Number) entry.getOrDefault("count", 0)).longValue())
                    .sum();
            return (int) total + 1;
        }
        return 1;
    }

    private void updateAlertOnSuccess(Map<String, Object> payload, int attempt) {
        UUID alertId = parseUuid(payload.get("alertId"));
        if (alertId == null) {
            return;
        }

        alertRepository.findById(alertId)
                .flatMap(existing -> alertRepository.save(new Alert(
                        existing.id(),
                        existing.incidentId(),
                        existing.channel(),
                        existing.destination(),
                        Alert.Status.DELIVERED.name(),
                        Math.max(existing.retryCount(), attempt - 1),
                        null,
                        OffsetDateTime.now(),
                        null,
                        existing.createdAt()
                )))
                .block(Duration.ofSeconds(5));
    }

    private void updateAlertOnFailure(Map<String, Object> payload, int attempt, String error) {
        UUID alertId = parseUuid(payload.get("alertId"));
        if (alertId == null) {
            return;
        }

        alertRepository.findById(alertId)
                .flatMap(existing -> alertRepository.save(new Alert(
                        existing.id(),
                        existing.incidentId(),
                        existing.channel(),
                        existing.destination(),
                        Alert.Status.PENDING.name(),
                        Math.max(existing.retryCount(), attempt),
                        error,
                        existing.sentAt(),
                        null,
                        existing.createdAt()
                )))
                .block(Duration.ofSeconds(5));
    }

    private UUID parseUuid(Object value) {
        try {
            if (value == null) {
                return null;
            }
            return UUID.fromString(String.valueOf(value));
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private String stringValue(Object value) {
        if (value == null) {
            return "";
        }
        if (value instanceof byte[] bytes) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
        return String.valueOf(value);
    }
}
