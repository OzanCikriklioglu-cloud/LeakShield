ALTER TABLE incidents
    ALTER COLUMN source_ip TYPE VARCHAR(64)
    USING source_ip::text;
