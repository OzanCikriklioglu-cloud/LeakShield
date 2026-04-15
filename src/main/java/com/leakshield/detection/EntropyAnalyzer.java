package com.leakshield.detection;

import com.knuddels.jtokkit.Encodings;
import com.knuddels.jtokkit.api.Encoding;
import com.knuddels.jtokkit.api.EncodingRegistry;
import com.knuddels.jtokkit.api.EncodingType;
import com.leakshield.detection.model.EntropyResult;
import io.micrometer.core.instrument.DistributionSummary;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * BPE token-efficiency entropy analyzer.
 *
 * Uses the jtokkit library (cl100k_base encoding, same as GPT-4) to tokenize
 * candidate strings. Secrets tokenize poorly because they are random byte
 * sequences; natural language tokenizes efficiently.
 *
 * Metric: token_efficiency = byte_length / token_count
 *   - Natural text  → efficiency > 5.0  (not flagged)
 *   - Secrets       → efficiency < 3.2  (flagged)
 */
@Component
public class EntropyAnalyzer {

    private static final Logger log = LoggerFactory.getLogger(EntropyAnalyzer.class);

    // Candidates: alphanumeric sequences of 16-512 characters
    private static final Pattern CANDIDATE_PATTERN =
            Pattern.compile("[A-Za-z0-9+/=_\\-]{16,512}");

    private final MeterRegistry meterRegistry;
    private final double threshold;
    private Encoding encoding;
    private DistributionSummary efficiencySummary;

    public EntropyAnalyzer(
            MeterRegistry meterRegistry,
            @Value("${leakshield.detection.entropy-threshold:3.2}") double threshold
    ) {
        this.meterRegistry = meterRegistry;
        this.threshold = threshold;
    }

    @PostConstruct
    public void init() {
        EncodingRegistry registry = Encodings.newDefaultEncodingRegistry();
        this.encoding = registry.getEncoding(EncodingType.CL100K_BASE);
        this.efficiencySummary = DistributionSummary.builder("leakshield.entropy.score")
                .description("BPE token efficiency distribution")
                .publishPercentiles(0.5, 0.95, 0.99)
                .register(meterRegistry);
        log.info("EntropyAnalyzer initialized with threshold={}", threshold);
    }

    /**
     * Extract candidate strings from the body and compute token efficiency for each.
     */
    public Mono<List<EntropyResult>> scan(String body) {
        return Mono.fromCallable(() -> scanSync(body))
                .subscribeOn(Schedulers.boundedElastic());
    }

    private List<EntropyResult> scanSync(String body) {
        if (body == null || body.isBlank()) {
            return Collections.emptyList();
        }

        List<EntropyResult> results = new ArrayList<>();
        Matcher m = CANDIDATE_PATTERN.matcher(body);

        while (m.find()) {
            String candidate = m.group();
            double efficiency = calculateTokenEfficiency(candidate);
            efficiencySummary.record(efficiency);

            boolean suspicious = efficiency < threshold;
            results.add(new EntropyResult(
                    candidate, efficiency,
                    m.start(), m.end(),
                    suspicious
            ));
        }

        return results;
    }

    /**
     * Calculate token efficiency for a single string.
     * Lower values indicate higher randomness (more likely a secret).
     */
    public double calculateTokenEfficiency(String candidate) {
        if (candidate == null || candidate.isEmpty()) {
            return Double.MAX_VALUE;
        }
        // jtokkit returns IntArrayList — use size() directly
        int tokenCount = encoding.encode(candidate).size();
        if (tokenCount == 0) {
            return Double.MAX_VALUE;
        }
        int byteLength = candidate.getBytes(StandardCharsets.UTF_8).length;
        return (double) byteLength / tokenCount;
    }
}
