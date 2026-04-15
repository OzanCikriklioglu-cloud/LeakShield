ALTER TABLE incident_details
    ALTER COLUMN context_metadata TYPE TEXT
    USING context_metadata::text;
