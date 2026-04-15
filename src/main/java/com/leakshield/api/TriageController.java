package com.leakshield.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.leakshield.detection.model.DetectionResult;
import com.leakshield.detection.model.EntropyResult;
import com.leakshield.detection.model.PatternMatch;
import com.leakshield.detection.model.PiiMatch;
import com.leakshield.domain.DetectionRule;
import com.leakshield.domain.Incident;
import com.leakshield.domain.IncidentDetail;
import com.leakshield.repository.IncidentDetailRepository;
import com.leakshield.repository.IncidentRepository;
import com.leakshield.triage.AiTriageService;
import com.leakshield.triage.TriageReport;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * REST API for AI-powered incident triage.
 * Requires ANALYST or ADMIN role.
 *
 * POST /api/incidents/{id}/triage - trigger on-demand AI analysis of an incident.
 */
@RestController
@RequestMapping("/api/incidents")
public class TriageController {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final IncidentRepository incidentRepository;
    private final IncidentDetailRepository incidentDetailRepository;
    private final AiTriageService aiTriageService;

    public TriageController(
            IncidentRepository incidentRepository,
            IncidentDetailRepository incidentDetailRepository,
            AiTriageService aiTriageService
    ) {
        this.incidentRepository = incidentRepository;
        this.incidentDetailRepository = incidentDetailRepository;
        this.aiTriageService = aiTriageService;
    }

    @PostMapping("/{id}/triage")
    public Mono<TriageReport> triggerTriage(@PathVariable UUID id) {
        return incidentRepository.findById(id)
                .switchIfEmpty(Mono.error(new RuleController.NotFoundException("Incident not found: " + id)))
                .flatMap(incident -> incidentDetailRepository.findByIncidentId(id).collectList()
                        .map(details -> buildDetectionResult(incident, details))
                        .flatMap(result -> aiTriageService.triage(incident, result))
                        .switchIfEmpty(Mono.error(new RuleController.BadRequestException(
                                "AI triage is disabled or risk score is below threshold"
                        ))));
    }

    private DetectionResult buildDetectionResult(Incident incident, List<IncidentDetail> details) {
        List<PatternMatch> patternMatches = new ArrayList<>();
        List<EntropyResult> entropyResults = new ArrayList<>();
        List<PiiMatch> piiMatches = new ArrayList<>();

        for (IncidentDetail detail : details) {
            String method = detail.detectionMethod() != null ? detail.detectionMethod().toUpperCase(Locale.ROOT) : "";
            Map<String, Object> metadata = parseMetadata(detail.contextMetadata());

            switch (method) {
                case "PATTERN" -> patternMatches.add(new PatternMatch(
                        stringValue(metadata.getOrDefault("rule", "stored-pattern-rule")),
                        stringValue(metadata.getOrDefault("rule", incident.secretType())),
                        stringValue(metadata.getOrDefault("category", incident.secretType())),
                        DetectionRule.Severity.HIGH,
                        detail.redactedValue() != null ? detail.redactedValue() : "[REDACTED]",
                        0,
                        0
                ));
                case "ENTROPY" -> entropyResults.add(new EntropyResult(
                        detail.redactedValue() != null ? detail.redactedValue() : "stored-entropy-match",
                        detail.entropyScore() != null ? detail.entropyScore() : 0.0,
                        0,
                        0,
                        true
                ));
                case "PII" -> {
                    PiiMatch.PiiType piiType = parsePiiType(metadata.get("piiType"));
                    if (piiType != null) {
                        piiMatches.add(new PiiMatch(
                                piiType,
                                detail.redactedValue() != null ? detail.redactedValue() : "[REDACTED]",
                                0,
                                0
                        ));
                    }
                }
                default -> {
                    // Ignore unknown detail rows instead of failing triage completely.
                }
            }
        }

        Incident.Action action = parseAction(incident.actionTaken());
        return new DetectionResult(patternMatches, entropyResults, piiMatches, incident.riskScore(), action);
    }

    private Map<String, Object> parseMetadata(String rawMetadata) {
        if (rawMetadata == null || rawMetadata.isBlank()) {
            return Map.of();
        }
        try {
            return MAPPER.readValue(rawMetadata, new TypeReference<>() {});
        } catch (Exception ignored) {
            return Map.of("raw", rawMetadata);
        }
    }

    private String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private PiiMatch.PiiType parsePiiType(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return PiiMatch.PiiType.valueOf(String.valueOf(value).toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private Incident.Action parseAction(String value) {
        try {
            return Incident.Action.valueOf(value);
        } catch (Exception ignored) {
            return Incident.Action.WARN;
        }
    }
}
