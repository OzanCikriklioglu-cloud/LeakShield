package com.leakshield.demo;

import org.springframework.stereotype.Component;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class DemoDeliveryStore {

    private static final int MAX_ATTEMPTS = 40;

    private final ConcurrentHashMap<String, AtomicInteger> remainingFailures = new ConcurrentHashMap<>();
    private final ConcurrentLinkedDeque<DeliveryAttempt> attempts = new ConcurrentLinkedDeque<>();

    public void planFailures(String scenarioId, int count) {
        remainingFailures.put(scenarioId, new AtomicInteger(Math.max(0, count)));
    }

    public boolean shouldFail(String scenarioId) {
        return remainingFailures
                .computeIfAbsent(scenarioId, ignored -> new AtomicInteger(0))
                .getAndUpdate(current -> Math.max(0, current - 1)) > 0;
    }

    public void recordAttempt(DeliveryAttempt attempt) {
        attempts.addFirst(attempt);
        while (attempts.size() > MAX_ATTEMPTS) {
            attempts.pollLast();
        }
    }

    public List<DeliveryAttempt> recentAttempts() {
        return new ArrayList<>(attempts);
    }

    public record DeliveryAttempt(
            String scenarioId,
            String correlationId,
            String destination,
            String status,
            int attempt,
            String queue,
            String note,
            OffsetDateTime createdAt
    ) {}
}
