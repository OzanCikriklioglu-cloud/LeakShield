CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES proxy_endpoints(id),
    rule_id VARCHAR(255) REFERENCES detection_rules(id),
    correlation_id VARCHAR(36) NOT NULL,
    secret_type VARCHAR(100) NOT NULL,
    matched_fragment_hash VARCHAR(64) NOT NULL,
    risk_score INT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    action_taken VARCHAR(20) NOT NULL,
    source_ip INET NOT NULL,
    request_method VARCHAR(10) NOT NULL,
    request_path VARCHAR(2048) NOT NULL,
    response_status INT NOT NULL,
    acknowledged BOOLEAN NOT NULL DEFAULT false,
    acknowledged_by VARCHAR(255),
    acknowledged_at TIMESTAMPTZ,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_incidents_endpoint_detected ON incidents(endpoint_id, detected_at DESC);
CREATE INDEX idx_incidents_hash ON incidents(matched_fragment_hash);
CREATE INDEX idx_incidents_action ON incidents(action_taken);
CREATE INDEX idx_incidents_correlation ON incidents(correlation_id);
