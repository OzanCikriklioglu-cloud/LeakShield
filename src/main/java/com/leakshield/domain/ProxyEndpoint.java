package com.leakshield.domain;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.time.OffsetDateTime;
import java.util.UUID;

@Table("proxy_endpoints")
public record ProxyEndpoint(
        @Id UUID id,
        String name,
        String targetUrl,
        String pathPrefix,
        int rateLimit,
        boolean redactionEnabled,
        boolean failOpen,
        boolean active,
        OffsetDateTime createdAt
) {}
