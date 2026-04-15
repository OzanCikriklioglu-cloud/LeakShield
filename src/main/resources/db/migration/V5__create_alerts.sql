CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(id),
    channel VARCHAR(20) NOT NULL,
    destination VARCHAR(2048) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    retry_count INT NOT NULL DEFAULT 0,
    last_error TEXT,
    sent_at TIMESTAMPTZ,
    next_retry_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_alerts_status ON alerts(status) WHERE status != 'DELIVERED';
CREATE INDEX idx_alerts_retry ON alerts(next_retry_at) WHERE status = 'PENDING';
CREATE INDEX idx_alerts_incident ON alerts(incident_id);
