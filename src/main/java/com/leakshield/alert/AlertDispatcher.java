package com.leakshield.alert;

import com.leakshield.config.RabbitConfig;
import com.leakshield.domain.Alert;
import com.leakshield.domain.Incident;
import com.leakshield.domain.IncidentDetail;
import com.leakshield.repository.AlertRepository;
import com.leakshield.repository.IncidentDetailRepository;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Component
public class AlertDispatcher {

    private static final Logger log = LoggerFactory.getLogger(AlertDispatcher.class);

    private final AlertDeduplicator deduplicator;
    private final AlertRepository alertRepository;
    private final IncidentDetailRepository detailRepository;
    private final RabbitTemplate rabbitTemplate;
    private final MeterRegistry meterRegistry;
    private final String demoWebhookUrl;

    private Counter deliveredCounter;
    private Counter failedCounter;

    public AlertDispatcher(
            AlertDeduplicator deduplicator,
            AlertRepository alertRepository,
            IncidentDetailRepository detailRepository,
            RabbitTemplate rabbitTemplate,
            MeterRegistry meterRegistry,
            @Value("${leakshield.demo.webhook-url:http://localhost:8080/demo/webhook-receiver}") String demoWebhookUrl
    ) {
        this.deduplicator = deduplicator;
        this.alertRepository = alertRepository;
        this.detailRepository = detailRepository;
        this.rabbitTemplate = rabbitTemplate;
        this.meterRegistry = meterRegistry;
        this.demoWebhookUrl = demoWebhookUrl;
    }

    @PostConstruct
    public void initMetrics() {
        this.deliveredCounter = Counter.builder("leakshield.alerts.delivered").register(meterRegistry);
        this.failedCounter = Counter.builder("leakshield.alerts.failed").register(meterRegistry);
    }

    public Mono<Void> dispatch(Incident incident) {
        return dispatch(incident, false);
    }

    public Mono<Void> dispatch(Incident incident, boolean bypassDeduplication) {
        Mono<Boolean> shouldSendAlert = bypassDeduplication
                ? Mono.just(true)
                : deduplicator.shouldSendAlert(incident.endpointId(), incident.secretType());

        return shouldSendAlert
                .flatMap(shouldSend -> {
                    if (!shouldSend) {
                        return Mono.empty();
                    }
                    return persistAndEnqueue(incident);
                })
                .onErrorResume(e -> {
                    log.error("Alert dispatch failed for incident {}: {}", incident.id(), e.getMessage());
                    return Mono.empty();
                });
    }

    private Mono<Void> persistAndEnqueue(Incident incident) {
        Alert alert = new Alert(
                null,
                incident.id(),
                Alert.Channel.WEBHOOK.name(),
                demoWebhookUrl,
                Alert.Status.PENDING.name(),
                0,
                null,
                null,
                null,
                OffsetDateTime.now()
        );

        return alertRepository.save(alert)
                .flatMap(saved -> detailRepository.findByIncidentId(incident.id()).collectList()
                        .doOnSuccess(details -> {
                            Map<String, Object> payload = buildPayload(incident, saved, details);
                            rabbitTemplate.convertAndSend(
                                    RabbitConfig.ALERT_EXCHANGE,
                                    RabbitConfig.ALERT_ROUTING_KEY,
                                    payload
                            );
                            log.info("Alert enqueued for incident {}", incident.id());
                            deliveredCounter.increment();
                        }))
                .doOnError(e -> failedCounter.increment())
                .then();
    }

    private Map<String, Object> buildPayload(Incident incident, Alert alert, List<IncidentDetail> details) {
        Map<String, Object> payload = new HashMap<>();
        payload.put("alertId", alert.id().toString());
        payload.put("incidentId", incident.id().toString());
        payload.put("secretType", incident.secretType());
        payload.put("riskScore", incident.riskScore());
        payload.put("action", incident.actionTaken());
        payload.put("endpoint", incident.endpointId().toString());
        payload.put("requestPath", incident.requestPath());
        payload.put("sourceIp", incident.sourceIp());
        payload.put("detectedAt", incident.detectedAt().toString());
        payload.put("correlationId", incident.correlationId());
        payload.put("destinationUrl", demoWebhookUrl);

        List<Map<String, Object>> forensics = details.stream().map(detail -> {
            Map<String, Object> entry = new HashMap<>();
            entry.put("detectionMethod", detail.detectionMethod());
            if (detail.fieldPath() != null) {
                entry.put("fieldPath", detail.fieldPath());
            }
            if (detail.entropyScore() != null) {
                entry.put("entropyScore", detail.entropyScore());
            }
            if (detail.redactedValue() != null) {
                entry.put("redactedValue", detail.redactedValue());
            }
            if (detail.contextMetadata() != null) {
                entry.put("contextMetadata", detail.contextMetadata());
            }
            return entry;
        }).toList();
        payload.put("forensics", forensics);

        return payload;
    }
}
