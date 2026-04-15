package com.leakshield.incident;

import com.leakshield.alert.AlertDispatcher;
import com.leakshield.detection.model.DetectionResult;
import com.leakshield.detection.model.EntropyResult;
import com.leakshield.detection.model.PatternMatch;
import com.leakshield.detection.model.PiiMatch;
import com.leakshield.domain.AuditLog;
import com.leakshield.domain.Incident;
import com.leakshield.domain.IncidentDetail;
import com.leakshield.domain.ProxyEndpoint;
import com.leakshield.repository.DetectionRuleRepository;
import com.leakshield.repository.IncidentDetailRepository;
import com.leakshield.repository.IncidentRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;

@Component
public class IncidentRecorder {

    private static final Logger log = LoggerFactory.getLogger(IncidentRecorder.class);

    private final IncidentRepository incidentRepository;
    private final IncidentDetailRepository detailRepository;
    private final DetectionRuleRepository detectionRuleRepository;
    private final IncidentDeduplicator deduplicator;
    private final AuditLogger auditLogger;
    private final AlertDispatcher alertDispatcher;

    public IncidentRecorder(
            IncidentRepository incidentRepository,
            IncidentDetailRepository detailRepository,
            DetectionRuleRepository detectionRuleRepository,
            IncidentDeduplicator deduplicator,
            AuditLogger auditLogger,
            AlertDispatcher alertDispatcher
    ) {
        this.incidentRepository = incidentRepository;
        this.detailRepository = detailRepository;
        this.detectionRuleRepository = detectionRuleRepository;
        this.deduplicator = deduplicator;
        this.auditLogger = auditLogger;
        this.alertDispatcher = alertDispatcher;
    }

    public Mono<Incident> record(
            DetectionResult result,
            ServerWebExchange exchange,
            ProxyEndpoint endpoint,
            String correlationId,
            Incident.Action action,
            int responseStatus
    ) {
        return record(result, exchange, endpoint, correlationId, action, responseStatus, false);
    }

    public Mono<Incident> record(
            DetectionResult result,
            ServerWebExchange exchange,
            ProxyEndpoint endpoint,
            String correlationId,
            Incident.Action action,
            int responseStatus,
            boolean bypassDeduplication
    ) {
        String primaryFragment = getPrimaryFragment(result);
        String fragmentHash = deduplicator.computeHash(endpoint.id() + ":" + primaryFragment);

        Mono<Incident> recentIncident = bypassDeduplication
                ? Mono.empty()
                : incidentRepository.findRecentByHash(fragmentHash, deduplicator.dedupWindowStart());

        return recentIncident
                .flatMap(existing -> {
                    log.debug("Duplicate incident suppressed - hash={}", fragmentHash);
                    return Mono.just(existing);
                })
                .switchIfEmpty(createNewIncident(
                        result, exchange, endpoint, correlationId, action, fragmentHash, responseStatus, bypassDeduplication
                ))
                .onErrorResume(e -> {
                    log.error("Failed to record incident: {}", e.getMessage());
                    return Mono.empty();
                });
    }

    public Mono<Incident> recordFailure(
            ServerWebExchange exchange,
            ProxyEndpoint endpoint,
            String correlationId,
            String errorMessage
    ) {
        String sourceIp = getClientIp(exchange);
        Incident incident = new Incident(
                null,
                endpoint.id(),
                null,
                correlationId,
                "INSPECTION_PIPELINE_FAILURE",
                deduplicator.computeHash(errorMessage),
                100,
                Incident.Action.BLOCKED_ON_FAILURE.name(),
                sourceIp,
                resolveRequestMethod(exchange),
                exchange.getRequest().getURI().getPath(),
                503,
                false,
                null,
                null,
                OffsetDateTime.now()
        );

        return incidentRepository.save(incident)
                .flatMap(saved -> auditLogger.log(
                                AuditLog.EventType.INSPECTION_FAILED,
                                "system",
                                "Detection pipeline failure: " + errorMessage,
                                saved.id(),
                                sourceIp,
                                correlationId
                        )
                        .thenReturn(saved)
                )
                .onErrorResume(e -> {
                    log.error("Failed to record inspection failure: {}", e.getMessage());
                    return auditLogger.log(
                                    AuditLog.EventType.INSPECTION_FAILED,
                                    "system",
                                    "Detection pipeline failure: " + errorMessage,
                                    null,
                                    sourceIp,
                                    correlationId
                            )
                            .then(Mono.empty());
                });
    }

    private Mono<Incident> createNewIncident(
            DetectionResult result,
            ServerWebExchange exchange,
            ProxyEndpoint endpoint,
            String correlationId,
            Incident.Action action,
            String fragmentHash,
            int responseStatus,
            boolean bypassDeduplication
    ) {
        String sourceIp = getClientIp(exchange);
        String primaryRuleId = result.patternMatches().isEmpty() ? null : result.patternMatches().getFirst().ruleId();

        if (primaryRuleId == null) {
            return saveIncident(
                    null,
                    result,
                    exchange,
                    endpoint,
                    correlationId,
                    action,
                    fragmentHash,
                    responseStatus,
                    sourceIp,
                    bypassDeduplication
            );
        }

        return detectionRuleRepository.existsById(primaryRuleId)
                .flatMap(exists -> saveIncident(
                        exists ? primaryRuleId : null,
                        result,
                        exchange,
                        endpoint,
                        correlationId,
                        action,
                        fragmentHash,
                        responseStatus,
                        sourceIp,
                        bypassDeduplication
                ));
    }

    private Mono<Incident> saveIncident(
            String ruleId,
            DetectionResult result,
            ServerWebExchange exchange,
            ProxyEndpoint endpoint,
            String correlationId,
            Incident.Action action,
            String fragmentHash,
            int responseStatus,
            String sourceIp,
            boolean bypassDeduplication
    ) {
        Incident incident = new Incident(
                null,
                endpoint.id(),
                ruleId,
                correlationId,
                result.primarySecretType(),
                fragmentHash,
                result.riskScore(),
                action.name(),
                sourceIp,
                resolveRequestMethod(exchange),
                exchange.getRequest().getURI().getPath(),
                responseStatus,
                false,
                null,
                null,
                OffsetDateTime.now()
        );

        return incidentRepository.save(incident)
                .flatMap(saved -> saveDetails(saved, result)
                        .then(auditLogger.log(
                                AuditLog.EventType.LEAK_DETECTED,
                                sourceIp,
                                "Secret detected: " + result.primarySecretType(),
                                saved.id(),
                                sourceIp,
                                correlationId
                        ))
                        .then(alertDispatcher.dispatch(saved, bypassDeduplication))
                        .thenReturn(saved));
    }

    private Mono<Void> saveDetails(Incident incident, DetectionResult result) {
        List<IncidentDetail> details = new ArrayList<>();

        for (PatternMatch match : result.patternMatches()) {
            details.add(new IncidentDetail(
                    null,
                    incident.id(),
                    null,
                    null,
                    null,
                    IncidentDetail.DetectionMethod.PATTERN.name(),
                    "{\"rule\":\"" + match.ruleId() + "\",\"category\":\"" + match.category() + "\"}"
            ));
        }

        for (EntropyResult entropy : result.entropyResults()) {
            if (entropy.suspicious()) {
                details.add(new IncidentDetail(
                        null,
                        incident.id(),
                        null,
                        null,
                        entropy.tokenEfficiency(),
                        IncidentDetail.DetectionMethod.ENTROPY.name(),
                        "{\"efficiency\":" + entropy.tokenEfficiency() + "}"
                ));
            }
        }

        for (PiiMatch pii : result.piiMatches()) {
            details.add(new IncidentDetail(
                    null,
                    incident.id(),
                    null,
                    maskValue(pii.matchedFragment()),
                    null,
                    IncidentDetail.DetectionMethod.PII.name(),
                    "{\"piiType\":\"" + pii.type().name() + "\"}"
            ));
        }

        if (details.isEmpty()) {
            return Mono.empty();
        }

        return detailRepository.saveAll(details).then();
    }

    private String getPrimaryFragment(DetectionResult result) {
        if (!result.patternMatches().isEmpty()) {
            return result.patternMatches().getFirst().matchedFragment();
        }
        if (result.hasHighEntropyResults()) {
            return result.entropyResults().stream()
                    .filter(EntropyResult::suspicious)
                    .findFirst()
                    .map(EntropyResult::candidate)
                    .orElse("entropy-anomaly");
        }
        if (!result.piiMatches().isEmpty()) {
            return result.piiMatches().getFirst().matchedFragment();
        }
        return "unknown";
    }

    private String getClientIp(ServerWebExchange exchange) {
        String forwardedFor = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (forwardedFor != null && !forwardedFor.isBlank()) {
            return sanitizeIp(forwardedFor.split(",")[0].trim());
        }
        if (exchange.getRequest().getRemoteAddress() != null) {
            return sanitizeIp(exchange.getRequest().getRemoteAddress().getAddress().getHostAddress());
        }
        return "0.0.0.0";
    }

    private String maskValue(String value) {
        if (value == null || value.isBlank()) {
            return "[REDACTED]";
        }
        if (value.length() <= 4) {
            return "*".repeat(value.length());
        }
        return "*".repeat(value.length() - 4) + value.substring(value.length() - 4);
    }

    private String resolveRequestMethod(ServerWebExchange exchange) {
        return exchange.getRequest().getMethod() != null
                ? exchange.getRequest().getMethod().name()
                : "UNKNOWN";
    }

    private String sanitizeIp(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return "0.0.0.0";
        }
        int zoneSeparatorIndex = ipAddress.indexOf('%');
        return zoneSeparatorIndex >= 0 ? ipAddress.substring(0, zoneSeparatorIndex) : ipAddress;
    }
}
