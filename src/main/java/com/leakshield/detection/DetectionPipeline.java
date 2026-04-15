package com.leakshield.detection;

import com.leakshield.detection.model.DetectionResult;
import com.leakshield.detection.model.EntropyResult;
import com.leakshield.detection.model.PatternMatch;
import com.leakshield.detection.model.PiiMatch;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.reactor.circuitbreaker.operator.CircuitBreakerOperator;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Orchestrates all three detection engines in parallel using {@code Mono.zip}.
 *
 * A secret must bypass ALL THREE layers to leak:
 *   1. Pattern Engine  — 700+ regex rules
 *   2. Entropy Analyzer — BPE token efficiency
 *   3. PII Scanner     — Luhn, SSN, IBAN, etc.
 *
 * Fail-secure: if ANY error occurs, the circuit breaker records the failure.
 * After 5 consecutive failures the breaker opens and callers get a 503.
 */
@Component
public class DetectionPipeline {

    private static final Logger log = LoggerFactory.getLogger(DetectionPipeline.class);

    private final PatternEngine patternEngine;
    private final EntropyAnalyzer entropyAnalyzer;
    private final PiiScanner piiScanner;
    private final RiskScorer riskScorer;
    private final CircuitBreaker circuitBreaker;
    private final MeterRegistry meterRegistry;

    private Counter inspectedCounter;
    private Counter detectedCounter;
    private Timer latencyTimer;

    public DetectionPipeline(
            PatternEngine patternEngine,
            EntropyAnalyzer entropyAnalyzer,
            PiiScanner piiScanner,
            RiskScorer riskScorer,
            CircuitBreaker detectionCircuitBreaker,
            MeterRegistry meterRegistry
    ) {
        this.patternEngine = patternEngine;
        this.entropyAnalyzer = entropyAnalyzer;
        this.piiScanner = piiScanner;
        this.riskScorer = riskScorer;
        this.circuitBreaker = detectionCircuitBreaker;
        this.meterRegistry = meterRegistry;
    }

    @PostConstruct
    public void initMetrics() {
        this.inspectedCounter = Counter.builder("leakshield.responses.inspected")
                .description("Total responses that passed through the inspection pipeline")
                .register(meterRegistry);
        this.detectedCounter = Counter.builder("leakshield.leaks.detected")
                .description("Total secrets detected")
                .register(meterRegistry);
        this.latencyTimer = Timer.builder("leakshield.inspection.latency")
                .description("Detection pipeline latency")
                .publishPercentiles(0.5, 0.95, 0.99)
                .register(meterRegistry);
    }

    /**
     * Inspect a response body for secrets.
     *
     * All three engines run in parallel via {@code Mono.zip}.
     * The circuit breaker wraps the entire pipeline — on failure the caller
     * receives an empty error signal and must fail-secure (return 503).
     */
    public Mono<DetectionResult> inspect(String body, RiskScorer.ResponseContext context) {
        return Mono.fromCallable(() -> Timer.start(meterRegistry))
                .flatMap(sample -> runPipeline(body, context)
                        .doOnSuccess(result -> {
                            sample.stop(latencyTimer);
                            inspectedCounter.increment();
                            if (result.hasFindings()) {
                                detectedCounter.increment();
                            }
                        })
                        .doOnError(e -> sample.stop(latencyTimer))
                )
                .transformDeferred(CircuitBreakerOperator.of(circuitBreaker));
    }

    private Mono<DetectionResult> runPipeline(String body, RiskScorer.ResponseContext context) {
        Mono<List<PatternMatch>> patternMono = patternEngine.scan(body);
        Mono<List<EntropyResult>> entropyMono = entropyAnalyzer.scan(body);
        Mono<List<PiiMatch>> piiMono = piiScanner.scan(body);

        // All three engines run in parallel — a secret must bypass all three
        return Mono.zip(patternMono, entropyMono, piiMono)
                .map(tuple -> {
                    List<PatternMatch> patterns = tuple.getT1();
                    List<EntropyResult> entropy = tuple.getT2();
                    List<PiiMatch> pii = tuple.getT3();

                    var riskScore = riskScorer.calculate(patterns, entropy, pii, context);

                    if (riskScore.score() > 0) {
                        log.info("Detection: score={} action={} patterns={} pii={}",
                                riskScore.score(), riskScore.action(),
                                patterns.size(), pii.size());
                    }

                    return new DetectionResult(patterns, entropy, pii, riskScore.score(), riskScore.action());
                });
    }
}
