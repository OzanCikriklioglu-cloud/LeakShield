package com.leakshield.api;

import com.leakshield.detection.PatternEngine;
import com.leakshield.detection.RegexSafetyValidator;
import com.leakshield.domain.DetectionRule;
import com.leakshield.repository.DetectionRuleRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.OffsetDateTime;
import java.util.List;

/**
 * REST API for detection rule management.
 *
 * All endpoints require ADMIN role (enforced by SecurityConfig).
 * User-submitted regex patterns are validated for ReDoS safety before storage.
 */
@RestController
@RequestMapping("/api/rules")
public class RuleController {

    private final DetectionRuleRepository ruleRepository;
    private final PatternEngine patternEngine;
    private final RegexSafetyValidator safetyValidator;

    public RuleController(
            DetectionRuleRepository ruleRepository,
            PatternEngine patternEngine,
            RegexSafetyValidator safetyValidator
    ) {
        this.ruleRepository = ruleRepository;
        this.patternEngine = patternEngine;
        this.safetyValidator = safetyValidator;
    }

    @GetMapping
    public Flux<DetectionRule> listRules() {
        return ruleRepository.findAllEnabledOrderBySeverityDesc();
    }

    @GetMapping("/{id}")
    public Mono<DetectionRule> getRule(@PathVariable String id) {
        return ruleRepository.findById(id)
                .switchIfEmpty(Mono.error(new NotFoundException("Rule not found: " + id)));
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Mono<DetectionRule> createRule(@Valid @RequestBody CreateRuleRequest request) {
        // ReDoS safety validation — MANDATORY for user-submitted patterns
        try {
            safetyValidator.validate(request.pattern());
        } catch (RegexSafetyValidator.RegexTooSlowException e) {
            return Mono.error(new BadRequestException(e.getMessage()));
        } catch (IllegalArgumentException e) {
            return Mono.error(new BadRequestException("Invalid regex: " + e.getMessage()));
        }

        int severityInt = DetectionRule.Severity.fromName(request.severity()).getDbValue();
        DetectionRule rule = new DetectionRule(
                request.id(), request.name(), request.category(),
                request.pattern(), request.entropyThreshold(),
                severityInt, true, 1,
                OffsetDateTime.now(), OffsetDateTime.now()
        );

        return ruleRepository.save(rule)
                .doOnSuccess(saved -> patternEngine.addRule(toCompiledRule(saved)));
    }

    @PutMapping("/{id}")
    public Mono<DetectionRule> updateRule(
            @PathVariable String id,
            @Valid @RequestBody CreateRuleRequest request
    ) {
        return ruleRepository.findById(id)
                .switchIfEmpty(Mono.error(new NotFoundException("Rule not found: " + id)))
                .flatMap(existing -> {
                    try {
                        safetyValidator.validate(request.pattern());
                    } catch (Exception e) {
                        return Mono.error(new BadRequestException(e.getMessage()));
                    }
                    int severityInt = DetectionRule.Severity.fromName(request.severity()).getDbValue();
                    DetectionRule updated = new DetectionRule(
                            existing.id(), request.name(), request.category(),
                            request.pattern(), request.entropyThreshold(),
                            severityInt, true, existing.version() + 1,
                            existing.createdAt(), OffsetDateTime.now()
                    );
                    return ruleRepository.save(updated)
                            .doOnSuccess(saved -> {
                                patternEngine.removeRule(existing.id());
                                patternEngine.addRule(toCompiledRule(saved));
                            });
                });
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> deleteRule(@PathVariable String id) {
        return ruleRepository.findById(id)
                .switchIfEmpty(Mono.error(new NotFoundException("Rule not found: " + id)))
                .flatMap(rule -> {
                    // Soft delete — disable the rule, remove from in-memory engine
                    DetectionRule disabled = new DetectionRule(
                            rule.id(), rule.name(), rule.category(),
                            rule.patternRegex(), rule.entropyThreshold(),
                            rule.severity(), false, rule.version(),
                            rule.createdAt(), OffsetDateTime.now()
                    );
                    patternEngine.removeRule(rule.id());
                    return ruleRepository.save(disabled).then();
                });
    }

    @PostMapping("/{id}/test")
    public Mono<TestRuleResponse> testRule(
            @PathVariable String id,
            @RequestBody TestRuleRequest request
    ) {
        return ruleRepository.findById(id)
                .switchIfEmpty(Mono.error(new NotFoundException("Rule not found: " + id)))
                        .flatMap(rule -> patternEngine.scan(request.sampleInput())
                        .map(matches -> {
                            List<String> ruleMatches = matches.stream()
                                    .filter(m -> m.ruleId().equals(rule.id()))
                                    .map(m -> m.matchedFragment())
                                    .toList();
                            return new TestRuleResponse(
                                    !ruleMatches.isEmpty(),
                                    ruleMatches.size(),
                                    ruleMatches
                            );
                        })
                );
    }

    // ─── Request / Response records ─────────────────────────────────────────

    public record CreateRuleRequest(
            @NotBlank String id,
            @NotBlank String name,
            @NotBlank String category,
            @NotBlank String pattern,
            @NotNull String severity,
            Double entropyThreshold
    ) {}

    public record TestRuleRequest(@NotBlank String sampleInput) {}

    public record TestRuleResponse(boolean matched, int matchCount, List<String> matches) {}

    private com.leakshield.detection.model.DetectionRule toCompiledRule(com.leakshield.domain.DetectionRule rule) {
        return new com.leakshield.detection.model.DetectionRule(
                rule.id(),
                rule.name(),
                rule.category(),
                rule.patternRegex(),
                com.leakshield.domain.DetectionRule.Severity.fromScore(rule.severity()),
                rule.entropyThreshold() != null,
                false
        );
    }

    // ─── Exceptions ──────────────────────────────────────────────────────────

    @ResponseStatus(HttpStatus.NOT_FOUND)
    static class NotFoundException extends RuntimeException {
        NotFoundException(String message) { super(message); }
    }

    @ResponseStatus(HttpStatus.BAD_REQUEST)
    static class BadRequestException extends RuntimeException {
        BadRequestException(String message) { super(message); }
    }
}
