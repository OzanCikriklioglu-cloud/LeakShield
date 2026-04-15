CREATE TABLE proxy_endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    target_url VARCHAR(2048) NOT NULL,
    path_prefix VARCHAR(255) NOT NULL UNIQUE,
    rate_limit INT NOT NULL DEFAULT 100,
    redaction_enabled BOOLEAN NOT NULL DEFAULT true,
    fail_open BOOLEAN NOT NULL DEFAULT false,
    active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_endpoints_path ON proxy_endpoints(path_prefix) WHERE active = true;
