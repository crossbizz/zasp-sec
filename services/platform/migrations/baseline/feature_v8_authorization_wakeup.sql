-- Wake the projector when the durable outbox changes. PostgreSQL delivers
-- the payload-free signal on commit and coalesces it within a transaction.
CREATE OR REPLACE FUNCTION zasp_authorization79.notify_pending() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $notify$
BEGIN
 PERFORM pg_catalog.pg_notify('zasp_authorization_pending', '');
 RETURN NULL;
END;
$notify$;
ALTER FUNCTION zasp_authorization79.notify_pending() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization79.notify_pending() FROM PUBLIC;

CREATE OR REPLACE TRIGGER zasp_authorization_notify_pending
 AFTER INSERT ON zasp_authorization79.outbox
 FOR EACH ROW EXECUTE FUNCTION zasp_authorization79.notify_pending();
