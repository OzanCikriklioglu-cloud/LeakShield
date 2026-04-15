package com.leakshield.api;

import com.leakshield.domain.Incident;
import com.leakshield.domain.IncidentDetail;
import com.leakshield.incident.AuditLogger;
import com.leakshield.repository.IncidentDetailRepository;
import com.leakshield.repository.IncidentRepository;
import org.springframework.security.core.Authentication;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.OffsetDateTime;
import java.util.UUID;

/**
 * REST API for incident management and forensic investigation.
 * Requires ANALYST or ADMIN role (enforced by SecurityConfig).
 */
@RestController
@RequestMapping("/api/incidents")
public class IncidentController {

    private final IncidentRepository incidentRepository;
    private final IncidentDetailRepository detailRepository;
    private final AuditLogger auditLogger;

    public IncidentController(
            IncidentRepository incidentRepository,
            IncidentDetailRepository detailRepository,
            AuditLogger auditLogger
    ) {
        this.incidentRepository = incidentRepository;
        this.detailRepository = detailRepository;
        this.auditLogger = auditLogger;
    }

    @GetMapping
    public Flux<Incident> listIncidents(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) UUID endpointId
    ) {
        int safeSize = Math.min(size, 100);
        PageRequest pageable = PageRequest.of(page, safeSize, Sort.by("detectedAt").descending());

        if (action != null) {
            return incidentRepository.findByActionTakenOrderByDetectedAtDesc(action.toUpperCase(), pageable);
        }
        if (endpointId != null) {
            return incidentRepository.findByEndpointIdOrderByDetectedAtDesc(endpointId, pageable);
        }
        return incidentRepository.findAllByOrderByDetectedAtDesc(pageable);
    }

    @GetMapping("/{id}")
    public Mono<IncidentWithDetails> getIncident(@PathVariable UUID id) {
        return incidentRepository.findById(id)
                .switchIfEmpty(Mono.error(new RuleController.NotFoundException("Incident not found: " + id)))
                .flatMap(incident -> detailRepository.findByIncidentId(id).collectList()
                        .map(details -> new IncidentWithDetails(incident, details))
                );
    }

    @GetMapping("/stats")
    public Mono<IncidentStats> getStats() {
        return Mono.zip(
                incidentRepository.count(),
                incidentRepository.countByActionTaken(Incident.Action.BLOCK.name()),
                incidentRepository.countByActionTaken(Incident.Action.REDACT.name()),
                incidentRepository.countByActionTaken(Incident.Action.WARN.name()),
                incidentRepository.countByDetectedAtAfter(OffsetDateTime.now().minusHours(24))
        ).map(tuple -> new IncidentStats(
                tuple.getT1(), tuple.getT2(), tuple.getT3(), tuple.getT4(), tuple.getT5()
        ));
    }

    @PostMapping("/{id}/acknowledge")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> acknowledge(@PathVariable UUID id, Authentication authentication) {
        String acknowledgedBy = authentication != null && authentication.getName() != null && !authentication.getName().isBlank()
                ? authentication.getName()
                : "system";

        return incidentRepository.findById(id)
                .switchIfEmpty(Mono.error(new RuleController.NotFoundException("Incident not found: " + id)))
                .flatMap(incident -> {
                    Incident acknowledged = new Incident(
                            incident.id(), incident.endpointId(), incident.ruleId(),
                            incident.correlationId(), incident.secretType(),
                            incident.matchedFragmentHash(), incident.riskScore(),
                            incident.actionTaken(), incident.sourceIp(),
                            incident.requestMethod(), incident.requestPath(),
                            incident.responseStatus(), true, acknowledgedBy,
                            OffsetDateTime.now(), incident.detectedAt()
                    );
                    return incidentRepository.save(acknowledged)
                            .then(auditLogger.log(
                                    com.leakshield.domain.AuditLog.EventType.INCIDENT_ACKNOWLEDGED,
                                    acknowledgedBy, "Incident acknowledged",
                                    id, null, null
                            ))
                            .then();
                });
    }

    // ─── Response records ────────────────────────────────────────────────────

    public record IncidentWithDetails(Incident incident, java.util.List<IncidentDetail> details) {}

    public record IncidentStats(
            long total, long blocked, long redacted, long warned, long last24h
    ) {}
}
