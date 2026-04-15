package com.leakshield.api;

import com.leakshield.domain.ProxyEndpoint;
import com.leakshield.proxy.ProxyRouteConfig;
import com.leakshield.repository.ProxyEndpointRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.time.OffsetDateTime;
import java.util.Set;
import java.util.UUID;

/**
 * REST API for backend service registration.
 * Requires ADMIN role (enforced by SecurityConfig).
 *
 * Security: target URLs are validated against an allowlist of permitted schemes
 * and blocked from RFC 1918 private ranges (SSRF prevention).
 */
@RestController
@RequestMapping("/api/endpoints")
public class EndpointController {

    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");
    private static final Set<String> BLOCKED_PREFIXES = Set.of(
            "169.254.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
            "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
            "172.28.", "172.29.", "172.30.", "172.31.", "192.168.", "127.", "0.0.0.0"
    );

    private final ProxyEndpointRepository endpointRepository;
    private final ProxyRouteConfig proxyRouteConfig;

    public EndpointController(
            ProxyEndpointRepository endpointRepository,
            ProxyRouteConfig proxyRouteConfig
    ) {
        this.endpointRepository = endpointRepository;
        this.proxyRouteConfig = proxyRouteConfig;
    }

    @GetMapping
    public Flux<ProxyEndpoint> listEndpoints() {
        return endpointRepository.findByActiveTrue();
    }

    @GetMapping("/{id}")
    public Mono<ProxyEndpoint> getEndpoint(@PathVariable UUID id) {
        return endpointRepository.findById(id)
                .switchIfEmpty(Mono.error(new RuleController.NotFoundException("Endpoint not found: " + id)));
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Mono<ProxyEndpoint> registerEndpoint(@Valid @RequestBody CreateEndpointRequest request) {
        validateTargetUrl(request.targetUrl());

        ProxyEndpoint endpoint = new ProxyEndpoint(
                null, request.name(), request.targetUrl(),
                request.pathPrefix(), request.rateLimit(),
                request.redactionEnabled(), false, true,
                OffsetDateTime.now()
        );

        return endpointRepository.save(endpoint)
                .doOnSuccess(proxyRouteConfig::addEndpoint);
    }

    @PutMapping("/{id}")
    public Mono<ProxyEndpoint> updateEndpoint(
            @PathVariable UUID id,
            @Valid @RequestBody CreateEndpointRequest request
    ) {
        validateTargetUrl(request.targetUrl());
        return endpointRepository.findById(id)
                .switchIfEmpty(Mono.error(new RuleController.NotFoundException("Endpoint not found: " + id)))
                .flatMap(existing -> {
                    ProxyEndpoint updated = new ProxyEndpoint(
                            existing.id(), request.name(), request.targetUrl(),
                            request.pathPrefix(), request.rateLimit(),
                            request.redactionEnabled(), existing.failOpen(), true,
                            existing.createdAt()
                    );
                    return endpointRepository.save(updated)
                            .doOnSuccess(saved -> proxyRouteConfig.replaceEndpoint(existing.pathPrefix(), saved));
                });
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> deactivateEndpoint(@PathVariable UUID id) {
        return endpointRepository.findById(id)
                .switchIfEmpty(Mono.error(new RuleController.NotFoundException("Endpoint not found: " + id)))
                .flatMap(existing -> {
                    ProxyEndpoint deactivated = new ProxyEndpoint(
                            existing.id(), existing.name(), existing.targetUrl(),
                            existing.pathPrefix(), existing.rateLimit(),
                            existing.redactionEnabled(), existing.failOpen(), false,
                            existing.createdAt()
                    );
                    proxyRouteConfig.removeEndpoint(existing.pathPrefix());
                    return endpointRepository.save(deactivated).then();
                });
    }

    private void validateTargetUrl(String url) {
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme();
            if (scheme == null || !ALLOWED_SCHEMES.contains(scheme.toLowerCase())) {
                throw new RuleController.BadRequestException(
                        "Invalid URL scheme. Only http and https are allowed."
                );
            }
            String host = uri.getHost();
            if (host == null) {
                throw new RuleController.BadRequestException("Invalid URL: missing host");
            }
            // SSRF prevention: block RFC 1918 private ranges
            for (String blocked : BLOCKED_PREFIXES) {
                if (host.startsWith(blocked) || host.equals("localhost")) {
                    throw new RuleController.BadRequestException(
                            "Private/loopback addresses are not allowed as proxy targets"
                    );
                }
            }
        } catch (IllegalArgumentException e) {
            throw new RuleController.BadRequestException("Invalid URL: " + e.getMessage());
        }
    }

    // ─── Request record ──────────────────────────────────────────────────────

    public record CreateEndpointRequest(
            @NotBlank String name,
            @NotBlank String targetUrl,
            @NotBlank String pathPrefix,
            @Min(1) int rateLimit,
            boolean redactionEnabled
    ) {}
}
