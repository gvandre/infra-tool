\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE role_owner;

-- Agrega 'wasabi' y 'gcp' al constraint de proveedores en credential_deliveries
ALTER TABLE public.credential_deliveries
    DROP CONSTRAINT IF EXISTS credential_deliveries_provider_check;

ALTER TABLE public.credential_deliveries
    ADD CONSTRAINT credential_deliveries_provider_check
    CHECK (provider IN ('resend', 'sftpgo', 'stalwart', 'wasabi', 'gcp', 'vault', 'fly', 'custom'));

RESET ROLE;
COMMIT;
