package com.leakshield.triage;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.leakshield.detection.model.DetectionResult;
import com.leakshield.domain.Incident;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.Map;

/**
 * AI-powered incident triage using the Claude API.
 *
 * When a high-risk secret is detected (score >= threshold), this service
 * calls the Claude API to:
 *   1. Classify the secret type more precisely
 *   2. Assess the blast radius (what could an attacker do with this?)
 *   3. Suggest immediate remediation steps
 *   4. Generate a human-readable incident summary
 *
 * This is gated behind AI_TRIAGE_ENABLED=true to keep cost predictable.
 * Only runs for incidents above the configured risk threshold.
 */
@Component
public class AiTriageService {

    private static final Logger log = LoggerFactory.getLogger(AiTriageService.class);
    private static final String CLAUDE_API_URL = "https://api.anthropic.com/v1/messages";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final WebClient webClient;
    private final String apiKey;
    private final String model;
    private final boolean enabled;
    private final int riskThreshold;

    public AiTriageService(
            WebClient alertWebClient,
            @Value("${leakshield.ai-triage.api-key:}") String apiKey,
            @Value("${leakshield.ai-triage.model:claude-sonnet-4-6}") String model,
            @Value("${leakshield.ai-triage.enabled:false}") boolean enabled,
            @Value("${leakshield.ai-triage.risk-threshold:70}") int riskThreshold
    ) {
        this.webClient = alertWebClient;
        this.apiKey = apiKey;
        this.model = model;
        this.enabled = enabled;
        this.riskThreshold = riskThreshold;
    }

    /**
     * Triage an incident using Claude AI.
     * Returns empty if triage is disabled, API key is missing, or risk is below threshold.
     */
    public Mono<TriageReport> triage(Incident incident, DetectionResult detectionResult) {
        if (!enabled || apiKey == null || apiKey.isBlank()) {
            return Mono.empty();
        }
        if (incident.riskScore() < riskThreshold) {
            return Mono.empty();
        }

        return Mono.fromCallable(() -> buildPrompt(incident, detectionResult))
                .flatMap(this::callClaudeApi)
                .map(response -> parseReport(response, incident))
                .doOnSuccess(report -> log.info(
                        "AI triage completed for incident {}: blast_radius={}",
                        incident.id(), report.blastRadius()
                ))
                .doOnError(e -> log.warn("AI triage failed for incident {}: {}", incident.id(), e.getMessage()))
                .onErrorResume(e -> Mono.empty())
                .subscribeOn(Schedulers.boundedElastic());
    }

    private String buildPrompt(Incident incident, DetectionResult result) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("You are a security incident triage expert. A secret has been detected in an HTTP response.\n\n");
        prompt.append("## Detection Details\n");
        prompt.append("- Secret Type: ").append(incident.secretType()).append("\n");
        prompt.append("- Risk Score: ").append(incident.riskScore()).append("/100\n");
        prompt.append("- Action Taken: ").append(incident.actionTaken()).append("\n");
        prompt.append("- Request Path: ").append(incident.requestPath()).append("\n");
        prompt.append("- HTTP Method: ").append(incident.requestMethod()).append("\n");
        prompt.append("- Response Status: ").append(incident.responseStatus()).append("\n");

        if (!result.patternMatches().isEmpty()) {
            prompt.append("- Matched Rules: ");
            result.patternMatches().forEach(m ->
                    prompt.append(m.ruleName()).append(" (").append(m.severity()).append("), ")
            );
            prompt.append("\n");
        }

        prompt.append("\n## Your Task\n");
        prompt.append("Provide a JSON response with exactly these fields:\n");
        prompt.append("{\n");
        prompt.append("  \"secretClassification\": \"precise type of secret (e.g. AWS IAM Access Key, PostgreSQL superuser password)\",\n");
        prompt.append("  \"blastRadius\": \"what an attacker can do with this secret (1-2 sentences)\",\n");
        prompt.append("  \"immediateActions\": [\"action 1\", \"action 2\", \"action 3\"],\n");
        prompt.append("  \"longTermActions\": [\"action 1\", \"action 2\"],\n");
        prompt.append("  \"severity\": \"CRITICAL|HIGH|MEDIUM|LOW\",\n");
        prompt.append("  \"summary\": \"1 sentence human-readable summary\"\n");
        prompt.append("}\n\n");
        prompt.append("Respond with JSON only. No markdown, no explanation.");

        return prompt.toString();
    }

    private Mono<String> callClaudeApi(String prompt) {
        Map<String, Object> requestBody = Map.of(
                "model", model,
                "max_tokens", 1024,
                "messages", List.of(
                        Map.of("role", "user", "content", prompt)
                )
        );

        return webClient.post()
                .uri(CLAUDE_API_URL)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .header("x-api-key", apiKey)
                .header("anthropic-version", "2023-06-01")
                .bodyValue(requestBody)
                .retrieve()
                .bodyToMono(Map.class)
                .map(response -> {
                    @SuppressWarnings("unchecked")
                    List<Map<String, Object>> content = (List<Map<String, Object>>) response.get("content");
                    if (content != null && !content.isEmpty()) {
                        return (String) content.getFirst().get("text");
                    }
                    return "{}";
                });
    }

    private TriageReport parseReport(String jsonResponse, Incident incident) {
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> parsed = MAPPER.readValue(jsonResponse, Map.class);
            return new TriageReport(
                    incident.id(),
                    (String) parsed.getOrDefault("secretClassification", incident.secretType()),
                    (String) parsed.getOrDefault("blastRadius", "Unknown"),
                    castToList(parsed.get("immediateActions")),
                    castToList(parsed.get("longTermActions")),
                    (String) parsed.getOrDefault("severity", "HIGH"),
                    (String) parsed.getOrDefault("summary", "Secret detected")
            );
        } catch (Exception e) {
            log.warn("Failed to parse AI triage response: {}", e.getMessage());
            return TriageReport.fallback(incident);
        }
    }

    @SuppressWarnings("unchecked")
    private List<String> castToList(Object obj) {
        if (obj instanceof List<?> list) {
            return (List<String>) list;
        }
        return List.of();
    }
}
