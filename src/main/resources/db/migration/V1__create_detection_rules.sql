CREATE TABLE detection_rules (
    id VARCHAR(255) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    category VARCHAR(50) NOT NULL,
    pattern_regex TEXT NOT NULL,
    entropy_threshold FLOAT,
    severity INT NOT NULL CHECK (severity BETWEEN 1 AND 4),
    enabled BOOLEAN NOT NULL DEFAULT true,
    version INT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_rules_category ON detection_rules(category);
CREATE INDEX idx_rules_enabled ON detection_rules(enabled) WHERE enabled = true;
