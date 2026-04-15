package com.leakshield.proxy;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.UUID;

/**
 * Assigns a unique correlation ID to every request.
 *
 * The ID is propagated as:
 *   - {@code X-Correlation-ID} response header
 *   - MDC key {@code correlationId} for structured logging
 *   - Exchange attribute {@code correlationId} for downstream access
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class CorrelationIdFilter implements WebFilter {

    public static final String HEADER = "X-Correlation-ID";
    public static final String ATTRIBUTE = "correlationId";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String correlationId = exchange.getRequest().getHeaders().getFirst(HEADER);
        if (correlationId == null || correlationId.isBlank()) {
            correlationId = UUID.randomUUID().toString();
        }

        final String id = correlationId;
        exchange.getAttributes().put(ATTRIBUTE, id);

        ServerHttpRequest mutatedRequest = exchange.getRequest().mutate()
                .header(HEADER, id)
                .build();

        ServerWebExchange mutatedExchange = exchange.mutate()
                .request(mutatedRequest)
                .response(exchange.getResponse())
                .build();

        mutatedExchange.getResponse().getHeaders().add(HEADER, id);

        return chain.filter(mutatedExchange)
                .contextWrite(ctx -> ctx.put(ATTRIBUTE, id))
                .doOnSubscribe(s -> MDC.put(ATTRIBUTE, id))
                .doFinally(s -> MDC.remove(ATTRIBUTE));
    }

    public static String getCorrelationId(ServerWebExchange exchange) {
        return exchange.getAttribute(ATTRIBUTE);
    }
}
