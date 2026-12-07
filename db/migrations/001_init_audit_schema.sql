\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE role_owner;

CREATE TABLE IF NOT EXISTS public.credential_deliveries (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    via_agent boolean NOT NULL DEFAULT false,
    provider text NOT NULL CHECK (provider IN ('resend', 'sftpgo', 'vault', 'fly', 'custom')),
    action text NOT NULL CHECK (action IN ('create', 'rotate', 'share', 'revoke')),
    resource_name text NOT NULL,
    recipient_email text NOT NULL,
    recipient_kind text NOT NULL CHECK (recipient_kind IN ('external', 'internal')),
    vault_item_id text,
    bw_send_id text,
    pin_protected boolean NOT NULL DEFAULT false,
    max_views integer NOT NULL DEFAULT 2 CHECK (max_views >= 1 AND max_views <= 20),
    expires_at timestamptz,
    mail_driver text NOT NULL CHECK (mail_driver IN ('outlook_smtp', 'resend', 'none')),
    mail_message_id text,
    status text NOT NULL CHECK (status IN ('sent', 'failed', 'revoked')),
    error_message text,
    revoked_at timestamptz,
    revoked_by text,
    revoke_reason text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_deliveries_created_at
    ON public.credential_deliveries (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_recipient_email
    ON public.credential_deliveries (recipient_email);
CREATE INDEX IF NOT EXISTS idx_deliveries_provider_status
    ON public.credential_deliveries (provider, status);

CREATE TABLE IF NOT EXISTS public.infra_audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    via_agent boolean NOT NULL DEFAULT false,
    provider text NOT NULL,
    operation text NOT NULL,
    target text NOT NULL,
    dry_run boolean NOT NULL DEFAULT false,
    result_status text NOT NULL CHECK (result_status IN ('ok', 'error')),
    error_code text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at
    ON public.infra_audit_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_provider
    ON public.infra_audit_events (provider, operation);

RESET ROLE;
COMMIT;
