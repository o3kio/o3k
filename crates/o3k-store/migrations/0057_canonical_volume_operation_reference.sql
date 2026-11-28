-- Native storage operations reference the authoritative native_volumes row.
-- Keep generic-resource compatibility optional for canonical volumes.
DROP TRIGGER IF EXISTS operations_validate_resource_reference;
CREATE TRIGGER operations_validate_resource_reference
BEFORE INSERT ON operations
BEGIN
    SELECT RAISE(ABORT, 'operation resource not found')
    WHERE NOT EXISTS (SELECT 1 FROM resources WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM canonical_networks WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM canonical_address_realms WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM native_volumes WHERE id = NEW.resource_id);
END;
