package com.leakshield.api;

import com.leakshield.config.RabbitConfig;
import com.leakshield.demo.DemoDeliveryStore;
import com.leakshield.demo.DemoJwtService;
import com.leakshield.detection.DetectionPipeline;
import com.leakshield.detection.PatternEngine;
import com.leakshield.detection.RiskScorer;
import com.leakshield.detection.model.DetectionResult;
import com.leakshield.domain.Alert;
import com.leakshield.domain.Incident;
import com.leakshield.domain.ProxyEndpoint;
import com.leakshield.incident.IncidentRecorder;
import com.leakshield.proxy.CorrelationIdFilter;
import com.leakshield.redaction.RedactionEngine;
import com.leakshield.repository.AlertRepository;
import com.leakshield.repository.IncidentRepository;
import com.leakshield.repository.ProxyEndpointRepository;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

@RestController
@RequestMapping("/demo")
public class DemoController {

    private final IncidentRepository incidentRepository;
    private final AlertRepository alertRepository;
    private final ProxyEndpointRepository proxyEndpointRepository;
    private final PatternEngine patternEngine;
    private final DetectionPipeline detectionPipeline;
    private final RedactionEngine redactionEngine;
    private final IncidentRecorder incidentRecorder;
    private final RabbitTemplate rabbitTemplate;
    private final DemoDeliveryStore demoDeliveryStore;
    private final DemoJwtService demoJwtService;
    private final DatabaseClient databaseClient;

    public DemoController(
            IncidentRepository incidentRepository,
            AlertRepository alertRepository,
            ProxyEndpointRepository proxyEndpointRepository,
            PatternEngine patternEngine,
            DetectionPipeline detectionPipeline,
            RedactionEngine redactionEngine,
            IncidentRecorder incidentRecorder,
            RabbitTemplate rabbitTemplate,
            DemoDeliveryStore demoDeliveryStore,
            DemoJwtService demoJwtService,
            DatabaseClient databaseClient
    ) {
        this.incidentRepository = incidentRepository;
        this.alertRepository = alertRepository;
        this.proxyEndpointRepository = proxyEndpointRepository;
        this.patternEngine = patternEngine;
        this.detectionPipeline = detectionPipeline;
        this.redactionEngine = redactionEngine;
        this.incidentRecorder = incidentRecorder;
        this.rabbitTemplate = rabbitTemplate;
        this.demoDeliveryStore = demoDeliveryStore;
        this.demoJwtService = demoJwtService;
        this.databaseClient = databaseClient;
    }

    @GetMapping("/overview")
    public Mono<DemoOverview> overview() {
        return Mono.zip(
                incidentRepository.count(),
                incidentRepository.countByActionTaken(Incident.Action.BLOCK.name()),
                incidentRepository.countByActionTaken(Incident.Action.REDACT.name()),
                incidentRepository.countByActionTaken(Incident.Action.WARN.name()),
                alertRepository.count(),
                proxyEndpointRepository.findByActiveTrue().count()
        ).map(tuple -> new DemoOverview(
                "LeakShield",
                "A runtime secret leak detector that scans live HTTP responses before they reach clients.",
                patternEngine.getRuleCount(),
                tuple.getT6(),
                tuple.getT1(),
                tuple.getT2(),
                tuple.getT3(),
                tuple.getT4(),
                tuple.getT5(),
                List.of(
                        "Intercept backend responses in real time",
                        "Detect secrets with regex, entropy, and PII analysis",
                        "Block or redact risky data before it leaks",
                        "Record incidents and dispatch alerts for investigation"
                )
        ));
    }

    @GetMapping("/scenarios")
    public List<DemoScenario> scenarios() {
        return List.of(
                new DemoScenario(
                        "aws-leak",
                        "Stolen Cloud Key",
                        "An attacker hits a broken debug endpoint and gets an AWS credential back in the response.",
                        "POST",
                        "/demo/scenarios/aws-leak/run",
                        "{\"error\":\"debug dump\",\"awsKey\":\"AKIAIOSFODNN7EXAMPLE\"}",
                        "curl.exe -X POST http://localhost:8080/demo/scenarios/aws-leak/run",
                        0,
                        "GET /proxy/demo-backend/debug/env"
                ),
                new DemoScenario(
                        "db-stacktrace",
                        "Stack Trace Secret",
                        "A noisy exception leaks a PostgreSQL connection string in a production error payload.",
                        "POST",
                        "/demo/scenarios/db-stacktrace/run",
                        "{\"trace\":\"jdbc:postgresql://admin:supersecret@prod.db.internal:5432/main\"}",
                        "curl.exe -X POST http://localhost:8080/demo/scenarios/db-stacktrace/run",
                        1,
                        "GET /proxy/demo-backend/api/data?fail=true"
                ),
                new DemoScenario(
                        "pii-checkout",
                        "Checkout PII Leak",
                        "A payment response accidentally returns a real-looking credit card number to the client.",
                        "POST",
                        "/demo/scenarios/pii-checkout/run",
                        "{\"payment\":{\"card\":\"4532015112830366\",\"name\":\"Jane Roe\"}}",
                        "curl.exe -X POST http://localhost:8080/demo/scenarios/pii-checkout/run",
                        0,
                        "GET /proxy/demo-backend/api/users/7"
                ),
                new DemoScenario(
                        "clean-response",
                        "Normal Traffic",
                        "A safe response should flow through without any intervention from LeakShield.",
                        "POST",
                        "/demo/scenarios/clean-response/run",
                        "{\"status\":\"OK\",\"build\":\"0.1.0\"}",
                        "curl.exe -X POST http://localhost:8080/demo/scenarios/clean-response/run",
                        0,
                        "GET /proxy/demo-backend/api/health"
                )
        );
    }

    @GetMapping("/live")
    public Mono<DemoLiveData> liveData() {
        Mono<List<IncidentSummary>> incidents = databaseClient.sql("""
                        SELECT id, action_taken, secret_type, request_path, response_status, detected_at, correlation_id
                        FROM incidents
                        ORDER BY detected_at DESC
                        LIMIT 8
                        """)
                .map((row, metadata) -> new IncidentSummary(
                        row.get("id", UUID.class),
                        row.get("action_taken", String.class),
                        row.get("secret_type", String.class),
                        row.get("request_path", String.class),
                        row.get("response_status", Integer.class) == null ? 0 : row.get("response_status", Integer.class),
                        row.get("detected_at", OffsetDateTime.class),
                        row.get("correlation_id", String.class)
                ))
                .all()
                .collectList();

        Mono<List<QueueSnapshot>> queues = Mono.fromCallable(() -> Stream.of(
                        RabbitConfig.IMMEDIATE_QUEUE,
                        RabbitConfig.RETRY_30S_QUEUE,
                        RabbitConfig.RETRY_2M_QUEUE,
                        RabbitConfig.RETRY_10M_QUEUE,
                        RabbitConfig.RETRY_1H_QUEUE,
                        RabbitConfig.DLQ
                ).map(this::queueSnapshot).toList())
                .subscribeOn(Schedulers.boundedElastic());

        Mono<List<WebhookDeliverySummary>> deliveries = Mono.fromSupplier(() -> demoDeliveryStore.recentAttempts().stream()
                .limit(10)
                .map(attempt -> new WebhookDeliverySummary(
                        attempt.scenarioId(),
                        attempt.status(),
                        attempt.attempt(),
                        attempt.queue(),
                        attempt.note(),
                        attempt.createdAt()
                ))
                .toList());

        Mono<List<AlertSummary>> alerts = alertRepository.findAll()
                .take(8)
                .map(alert -> new AlertSummary(
                        alert.id(),
                        alert.status(),
                        alert.retryCount(),
                        alert.destination(),
                        alert.createdAt(),
                        alert.sentAt()
                ))
                .collectList();

        return Mono.zip(incidents, queues, deliveries, alerts)
                .map(tuple -> new DemoLiveData(tuple.getT1(), tuple.getT2(), tuple.getT3(), tuple.getT4()));
    }

    @GetMapping("/proxy-targets")
    public List<ProxyDemoTarget> proxyTargets() {
        return List.of(
                new ProxyDemoTarget("Proxy Debug Leak", "/proxy/demo-backend/debug/env", "This should be blocked because it exposes cloud credentials."),
                new ProxyDemoTarget("Proxy DB Error", "/proxy/demo-backend/api/data?fail=true", "This should be blocked or redacted because it leaks a database URI."),
                new ProxyDemoTarget("Proxy User PII", "/proxy/demo-backend/api/users/7", "This should be redacted or warned because it returns PII."),
                new ProxyDemoTarget("Proxy Health", "/proxy/demo-backend/api/health", "This clean endpoint should pass through.")
        );
    }

    @GetMapping("/auth/token")
    public DemoTokenResponse issueDemoToken(@RequestParam(defaultValue = "ANALYST") String role) {
        DemoJwtService.DemoToken token = demoJwtService.issueToken(
                "demo-user",
                List.of(role.toUpperCase()),
                Duration.ofHours(2)
        );
        return new DemoTokenResponse(
                token.accessToken(),
                token.authorizationHeader(),
                token.expiresAt(),
                "GET",
                "/proxy/demo-backend/api/health"
        );
    }

    @PostMapping("/scenarios/{id}/run")
    public Mono<ScenarioExecution> runScenario(@PathVariable String id, ServerWebExchange exchange) {
        DemoScenario scenario = scenarios().stream()
                .filter(candidate -> candidate.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new RuleController.NotFoundException("Scenario not found: " + id));

        demoDeliveryStore.planFailures(scenario.id(), scenario.plannedWebhookFailures());

        RiskScorer.ResponseContext context = new RiskScorer.ResponseContext(
                "db-stacktrace".equals(id),
                true
        );

        return detectionPipeline.inspect(scenario.sampleResponseBody(), context)
                .flatMap(result -> persistScenarioOutcome(exchange, scenario, result));
    }

    @PostMapping("/webhook-receiver")
    public ResponseEntity<Map<String, Object>> receiveWebhook(@RequestBody Map<String, Object> payload) {
        String scenarioId = String.valueOf(payload.getOrDefault("scenarioId", "incident-alert"));
        String correlationId = String.valueOf(payload.getOrDefault("correlationId", "n/a"));
        boolean shouldFail = demoDeliveryStore.shouldFail(scenarioId);

        demoDeliveryStore.recordAttempt(new DemoDeliveryStore.DeliveryAttempt(
                scenarioId,
                correlationId,
                "/demo/webhook-receiver",
                shouldFail ? "WEBHOOK_503" : "WEBHOOK_200",
                ((Number) payload.getOrDefault("attempt", 1)).intValue(),
                "receiver",
                shouldFail ? "Receiver intentionally failed to demonstrate retry flow" : "Receiver accepted alert",
                OffsetDateTime.now()
        ));

        if (shouldFail) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(Map.of(
                            "status", "retrying",
                            "message", "Intentional demo failure to show retry queue behavior"
                    ));
        }

        return ResponseEntity.ok(Map.of(
                "status", "ok",
                "message", "Webhook accepted"
        ));
    }

    private Mono<ScenarioExecution> persistScenarioOutcome(
            ServerWebExchange exchange,
            DemoScenario scenario,
            DetectionResult result
    ) {
        String redactedBody = result.action() == Incident.Action.REDACT || result.action() == Incident.Action.BLOCK
                ? redactionEngine.redact(scenario.sampleResponseBody(), result)
                : scenario.sampleResponseBody();

        if (result.action() == Incident.Action.PASS) {
            return Mono.just(new ScenarioExecution(
                    scenario,
                    result.action().name(),
                    result.riskScore(),
                    result.primarySecretType(),
                    result.patternMatches().stream().map(match -> match.ruleName()).toList(),
                    result.piiMatches().stream().map(match -> match.type().name()).toList(),
                    redactedBody,
                    explanationFor(result),
                    null,
                    false
            ));
        }

        return ensureDemoEndpoint()
                .flatMap(endpoint -> incidentRecorder.record(
                        result,
                        exchange,
                        endpoint,
                        resolveCorrelationId(exchange),
                        result.action(),
                        200,
                        true
                ))
                .flatMap(incident -> alertRepository.findByIncidentId(incident.id()).count()
                        .map(alertCount -> new ScenarioExecution(
                                scenario,
                                result.action().name(),
                                result.riskScore(),
                                result.primarySecretType(),
                                result.patternMatches().stream().map(match -> match.ruleName()).toList(),
                                result.piiMatches().stream().map(match -> match.type().name()).toList(),
                                redactedBody,
                                explanationFor(result),
                                incident.id(),
                                alertCount > 0
                        )))
                .switchIfEmpty(Mono.just(new ScenarioExecution(
                        scenario,
                        result.action().name(),
                        result.riskScore(),
                        result.primarySecretType(),
                        result.patternMatches().stream().map(match -> match.ruleName()).toList(),
                        result.piiMatches().stream().map(match -> match.type().name()).toList(),
                        redactedBody,
                        explanationFor(result) + " Incident persistence failed; check logs for details.",
                        null,
                        false
                )));
    }

    private String explanationFor(DetectionResult result) {
        return switch (result.action()) {
            case BLOCK -> "LeakShield blocked the response and enqueued a real alert.";
            case REDACT -> "LeakShield redacted the dangerous fragment, stored an incident, and enqueued a real alert.";
            case WARN -> "LeakShield allowed the response but still stored an incident and dispatched an alert.";
            case PASS -> "LeakShield considers this response safe to pass through unchanged.";
            case BLOCKED_ON_FAILURE -> "LeakShield failed secure and stopped traffic because inspection failed.";
        };
    }

    private Mono<ProxyEndpoint> ensureDemoEndpoint() {
        return proxyEndpointRepository.findByName("Leaky Backend Demo")
                .switchIfEmpty(proxyEndpointRepository.save(new ProxyEndpoint(
                        null,
                        "Leaky Backend Demo",
                        "http://leaky-backend:9090",
                        "/demo-backend",
                        100,
                        true,
                        false,
                        true,
                        OffsetDateTime.now()
                )));
    }

    private String resolveCorrelationId(ServerWebExchange exchange) {
        String correlationId = CorrelationIdFilter.getCorrelationId(exchange);
        return correlationId != null && !correlationId.isBlank()
                ? correlationId
                : UUID.randomUUID().toString();
    }

    private QueueSnapshot queueSnapshot(String queueName) {
        Map<String, Object> result = rabbitTemplate.execute(channel -> Map.of(
                "ready", channel.messageCount(queueName),
                "consumers", channel.consumerCount(queueName)
        ));
        if (result == null) {
            return new QueueSnapshot(queueName, 0, 0);
        }
        Number ready = (Number) result.getOrDefault("ready", 0L);
        Number consumers = (Number) result.getOrDefault("consumers", 0L);
        return new QueueSnapshot(queueName, ready.longValue(), consumers.longValue());
    }

    public record DemoOverview(
            String name,
            String summary,
            int loadedRules,
            long activeEndpoints,
            long totalIncidents,
            long blockedIncidents,
            long redactedIncidents,
            long warnedIncidents,
            long alerts,
            List<String> capabilities
    ) {}

    public record DemoScenario(
            String id,
            String title,
            String attackerStory,
            String method,
            String endpoint,
            String sampleResponseBody,
            String curlExample,
            int plannedWebhookFailures,
            String proxyPath
    ) {}

    public record ScenarioExecution(
            DemoScenario scenario,
            String action,
            int riskScore,
            String primarySecretType,
            List<String> matchedRules,
            List<String> piiTypes,
            String responsePreview,
            String explanation,
            UUID incidentId,
            boolean alertCreated
    ) {}

    public record DemoLiveData(
            List<IncidentSummary> incidents,
            List<QueueSnapshot> queues,
            List<WebhookDeliverySummary> deliveries,
            List<AlertSummary> alerts
    ) {}

    public record IncidentSummary(
            UUID id,
            String action,
            String secretType,
            String requestPath,
            int responseStatus,
            OffsetDateTime detectedAt,
            String correlationId
    ) {}

    public record QueueSnapshot(
            String name,
            long ready,
            long consumers
    ) {}

    public record WebhookDeliverySummary(
            String scenarioId,
            String status,
            int attempt,
            String queue,
            String note,
            OffsetDateTime createdAt
    ) {}

    public record AlertSummary(
            UUID id,
            String status,
            int retryCount,
            String destination,
            OffsetDateTime createdAt,
            OffsetDateTime sentAt
    ) {}

    public record ProxyDemoTarget(
            String title,
            String path,
            String expectation
    ) {}

    public record DemoTokenResponse(
            String accessToken,
            String authorizationHeader,
            OffsetDateTime expiresAt,
            String method,
            String sampleProxyPath
    ) {}
}
