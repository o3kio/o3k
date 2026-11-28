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

-- Agent commands may target a canonical service-owned resource, but their
-- scope must still match the durable operation they execute.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM agent_commands commands
        LEFT JOIN operations ON operations.id = commands.operation_id
        WHERE operations.id IS NULL OR operations.resource_id <> commands.resource_id
    ) THEN
        RAISE EXCEPTION 'existing agent command operation resource mismatch';
    END IF;
END;
$$;

ALTER TABLE agent_commands DROP CONSTRAINT agent_commands_resource_id_fkey;

CREATE OR REPLACE FUNCTION o3k_validate_agent_command_operation_resource()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
        FOR KEY SHARE
    ) THEN
        RAISE EXCEPTION 'agent command operation resource mismatch';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER agent_commands_validate_operation_resource
BEFORE INSERT OR UPDATE OF operation_id, resource_id ON agent_commands
FOR EACH ROW EXECUTE FUNCTION o3k_validate_agent_command_operation_resource();
