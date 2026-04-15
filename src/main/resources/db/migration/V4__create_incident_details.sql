CREATE TABLE incident_details (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    field_path VARCHAR(1024),
    redacted_value TEXT,
    entropy_score FLOAT,
    detection_method VARCHAR(20) NOT NULL CHECK (detection_method IN ('PATTERN', 'ENTROPY', 'PII')),
    context_metadata JSONB
);

CREATE INDEX idx_details_incident ON incident_details(incident_id);
