package com.leakshield.proxy;

import com.leakshield.detection.DetectionPipeline;
import com.leakshield.detection.RiskScorer.ResponseContext;
import com.leakshield.detection.model.DetectionResult;
import com.leakshield.domain.Incident;
import com.leakshield.domain.ProxyEndpoint;
import com.leakshield.incident.IncidentRecorder;
import com.leakshield.redaction.RedactionEngine;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;

/**
 * Core reverse proxy logic.
 *
 * Flow for each proxied request:
 *   1. Forward to backend using WebClient (non-blocking)
 *   2. Buffer response body
 *   3. Run DetectionPipeline (parallel engines)
 *   4. Based on risk score:
 *      - BLOCK  -> return 403
 *      - REDACT -> redact body, forward modified response
 *      - WARN   -> forward original, log incident
 *      - PASS   -> forward original
 *   5. Fail-secure: any exception -> 503
 */
@Component
public class ProxyHandler {

    private static final Logger log = LoggerFactory.getLogger(ProxyHandler.class);
    private static final String FAIL_SECURE_BODY = "{\"error\":\"Service temporarily unavailable\"}";
    private static final String BLOCKED_BODY = "{\"error\":\"Response blocked: security policy violation\"}";

    private final WebClient proxyWebClient;
    private final DetectionPipeline detectionPipeline;
    private final RedactionEngine redactionEngine;
    private final IncidentRecorder incidentRecorder;
    private final MeterRegistry meterRegistry;

    private Counter requestsTotal;
    private Counter blockedCounter;
    private Counter redactedCounter;
    private Timer proxyLatency;

    public ProxyHandler(
            WebClient proxyWebClient,
            DetectionPipeline detectionPipeline,
            RedactionEngine redactionEngine,
            IncidentRecorder incidentRecorder,
            MeterRegistry meterRegistry
    ) {
        this.proxyWebClient = proxyWebClient;
        this.detectionPipeline = detectionPipeline;
        this.redactionEngine = redactionEngine;
        this.incidentRecorder = incidentRecorder;
        this.meterRegistry = meterRegistry;
    }

    @PostConstruct
    public void initMetrics() {
        this.requestsTotal = Counter.builder("leakshield.requests.total").register(meterRegistry);
        this.blockedCounter = Counter.builder("leakshield.leaks.blocked").register(meterRegistry);
        this.redactedCounter = Counter.builder("leakshield.leaks.redacted").register(meterRegistry);
        this.proxyLatency = Timer.builder("leakshield.proxy.latency")
                .publishPercentiles(0.5, 0.95, 0.99)
                .register(meterRegistry);
    }

    public Mono<Void> proxy(ServerWebExchange exchange, ProxyEndpoint endpoint) {
        requestsTotal.increment();
        Timer.Sample sample = Timer.start(meterRegistry);
        String correlationId = CorrelationIdFilter.getCorrelationId(exchange);

        return forwardRequest(exchange, endpoint)
                .flatMap(backendResponse -> inspectAndRespond(exchange, backendResponse, endpoint, correlationId))
                .onErrorResume(e -> failSecure(exchange, endpoint, correlationId, e))
                .doFinally(signalType -> sample.stop(proxyLatency));
    }

    private Mono<BackendResponse> forwardRequest(ServerWebExchange exchange, ProxyEndpoint endpoint) {
        String proxyPath = exchange.getRequest().getURI().getPath();
        String externalPath = proxyPath.startsWith("/proxy") ? proxyPath.substring("/proxy".length()) : proxyPath;
        String path = externalPath.startsWith(endpoint.pathPrefix())
                ? externalPath.substring(endpoint.pathPrefix().length())
                : externalPath;
        String targetUrl = endpoint.targetUrl() + path;
        String queryString = exchange.getRequest().getURI().getQuery();
        if (queryString != null && !queryString.isEmpty()) {
            targetUrl += "?" + queryString;
        }

        return proxyWebClient
                .method(exchange.getRequest().getMethod())
                .uri(targetUrl)
                .headers(headers -> {
                    headers.addAll(exchange.getRequest().getHeaders());
                    headers.remove(HttpHeaders.HOST);
                })
                .body(exchange.getRequest().getBody(), byte[].class)
                .exchangeToMono(response -> response.bodyToMono(String.class)
                        .defaultIfEmpty("")
                        .map(body -> new BackendResponse(
                                response.statusCode(),
                                response.headers().asHttpHeaders(),
                                body
                        )));
    }

    private Mono<Void> inspectAndRespond(
            ServerWebExchange exchange,
            BackendResponse backendResponse,
            ProxyEndpoint endpoint,
            String correlationId
    ) {
        boolean isError = backendResponse.status().is4xxClientError()
                || backendResponse.status().is5xxServerError();
        boolean isJson = isJsonContent(backendResponse.headers());
        ResponseContext context = new ResponseContext(isError, isJson);

        return detectionPipeline.inspect(backendResponse.body(), context)
                .flatMap(result -> handleDetectionResult(
                        exchange, backendResponse, result, endpoint, correlationId
                ))
                .onErrorResume(e -> failSecure(exchange, endpoint, correlationId, e));
    }

    private Mono<Void> handleDetectionResult(
            ServerWebExchange exchange,
            BackendResponse backendResponse,
            DetectionResult result,
            ProxyEndpoint endpoint,
            String correlationId
    ) {
        return switch (result.action()) {
            case BLOCK -> {
                blockedCounter.increment();
                log.warn("[{}] Response BLOCKED - risk={}", correlationId, result.riskScore());
                yield incidentRecorder.record(
                                result,
                                exchange,
                                endpoint,
                                correlationId,
                                Incident.Action.BLOCK,
                                HttpStatus.FORBIDDEN.value()
                        )
                        .then(writeResponse(exchange, HttpStatus.FORBIDDEN, null, BLOCKED_BODY));
            }
            case REDACT -> {
                redactedCounter.increment();
                log.info("[{}] Response REDACTED - risk={}", correlationId, result.riskScore());
                String redacted = redactionEngine.redact(backendResponse.body(), result);
                yield incidentRecorder.record(
                                result,
                                exchange,
                                endpoint,
                                correlationId,
                                Incident.Action.REDACT,
                                backendResponse.status().value()
                        )
                        .then(writeResponse(exchange, backendResponse.status(), backendResponse.headers(), redacted));
            }
            case WARN -> {
                log.info("[{}] Response passed with WARNING - risk={}", correlationId, result.riskScore());
                yield incidentRecorder.record(
                                result,
                                exchange,
                                endpoint,
                                correlationId,
                                Incident.Action.WARN,
                                backendResponse.status().value()
                        )
                        .then(passThrough(exchange, backendResponse));
            }
            case PASS, BLOCKED_ON_FAILURE -> passThrough(exchange, backendResponse);
        };
    }

    private Mono<Void> failSecure(
            ServerWebExchange exchange,
            ProxyEndpoint endpoint,
            String correlationId,
            Throwable error
    ) {
        log.error("[{}] Detection pipeline failed - returning 503 (fail-secure): {}", correlationId, error.getMessage());
        return incidentRecorder.recordFailure(exchange, endpoint, correlationId, error.getMessage())
                .then(writeResponse(exchange, HttpStatus.SERVICE_UNAVAILABLE, null, FAIL_SECURE_BODY));
    }

    private Mono<Void> passThrough(ServerWebExchange exchange, BackendResponse backendResponse) {
        exchange.getResponse().setStatusCode(backendResponse.status());
        copyHeaders(exchange, backendResponse.headers());
        byte[] bodyBytes = backendResponse.body().getBytes(StandardCharsets.UTF_8);
        return exchange.getResponse().writeWith(
                Mono.just(exchange.getResponse().bufferFactory().wrap(bodyBytes))
        );
    }

    private Mono<Void> writeResponse(
            ServerWebExchange exchange,
            HttpStatusCode status,
            HttpHeaders headers,
            String body
    ) {
        exchange.getResponse().setStatusCode(status);
        if (headers != null) {
            copyHeaders(exchange, headers);
        } else {
            exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return exchange.getResponse().writeWith(
                Mono.just(exchange.getResponse().bufferFactory().wrap(bytes))
        );
    }

    private void copyHeaders(ServerWebExchange exchange, HttpHeaders headers) {
        exchange.getResponse().getHeaders().clear();
        exchange.getResponse().getHeaders().addAll(headers);
        exchange.getResponse().getHeaders().remove(HttpHeaders.CONTENT_LENGTH);
        exchange.getResponse().getHeaders().remove(HttpHeaders.TRANSFER_ENCODING);
        if (!exchange.getResponse().getHeaders().containsKey(HttpHeaders.CONTENT_TYPE)) {
            exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        }
    }

    private boolean isJsonContent(HttpHeaders headers) {
        MediaType contentType = headers.getContentType();
        return contentType != null && (
                contentType.isCompatibleWith(MediaType.APPLICATION_JSON) ||
                contentType.toString().contains("json")
        );
    }

    private record BackendResponse(
            HttpStatusCode status,
            HttpHeaders headers,
            String body
    ) {}
}
