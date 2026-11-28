-- Native storage operations reference the authoritative native_volumes row.
-- Keep generic-resource compatibility optional for canonical volumes.
CREATE OR REPLACE FUNCTION o3k_validate_operation_resource_reference()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM resources WHERE id = NEW.resource_id FOR KEY SHARE)
       AND NOT EXISTS (SELECT 1 FROM canonical_networks WHERE id = NEW.resource_id FOR KEY SHARE)
       AND NOT EXISTS (SELECT 1 FROM canonical_address_realms WHERE id = NEW.resource_id FOR KEY SHARE)
       AND NOT EXISTS (SELECT 1 FROM native_volumes WHERE id = NEW.resource_id FOR KEY SHARE)
    THEN
        RAISE EXCEPTION 'operation resource not found';
    END IF;
    RETURN NEW;
END;
$$;
