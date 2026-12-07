from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from infra_cli.config import Settings


class AuditDatabaseError(RuntimeError):
    """Error operando contra PostgreSQL (local o Neon)."""


class AuditRepository:
    """Repositorio DML para `credential_deliveries` e `infra_audit_events` usando `role_app`."""

    def __init__(self, settings: Settings) -> None:
        self._dsn = settings.effective_database_url

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        try:
            return psycopg.connect(self._dsn, row_factory=dict_row, connect_timeout=10)
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"No se pudo conectar a PostgreSQL: {exc}") from exc

    def check_health(self) -> dict[str, Any]:
        sql = """
            SELECT
                version() AS pg_version,
                current_database() AS database,
                current_user AS db_role,
                (SELECT count(*) FROM public.credential_deliveries) AS deliveries_count,
                (SELECT count(*) FROM public.infra_audit_events) AS audit_events_count
        """
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql)
                row = cur.fetchone()
                return dict(row) if row else {}
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Fallo verificando salud de PostgreSQL: {exc}") from exc

    def record_delivery(
        self,
        *,
        delivery_id: UUID,
        actor: str,
        via_agent: bool,
        provider: str,
        action: str,
        resource_name: str,
        recipient_email: str,
        recipient_kind: str,
        vault_item_id: str | None,
        bw_send_id: str | None,
        pin_protected: bool,
        max_views: int,
        expires_at: datetime | None,
        mail_driver: str,
        mail_message_id: str | None,
        status: str,
        error_message: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        sql = """
            INSERT INTO public.credential_deliveries (
                id, actor, via_agent, provider, action, resource_name,
                recipient_email, recipient_kind, vault_item_id, bw_send_id,
                pin_protected, max_views, expires_at, mail_driver,
                mail_message_id, status, error_message, metadata
            ) VALUES (
                %(id)s, %(actor)s, %(via_agent)s, %(provider)s, %(action)s, %(resource_name)s,
                %(recipient_email)s, %(recipient_kind)s, %(vault_item_id)s, %(bw_send_id)s,
                %(pin_protected)s, %(max_views)s, %(expires_at)s, %(mail_driver)s,
                %(mail_message_id)s, %(status)s, %(error_message)s, %(metadata)s
            )
        """
        params = {
            "id": delivery_id,
            "actor": actor,
            "via_agent": via_agent,
            "provider": provider,
            "action": action,
            "resource_name": resource_name,
            "recipient_email": recipient_email,
            "recipient_kind": recipient_kind,
            "vault_item_id": vault_item_id,
            "bw_send_id": bw_send_id,
            "pin_protected": pin_protected,
            "max_views": max_views,
            "expires_at": expires_at,
            "mail_driver": mail_driver,
            "mail_message_id": mail_message_id,
            "status": status,
            "error_message": error_message,
            "metadata": Jsonb(metadata or {}),
        }
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql, params)
                conn.commit()
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Error guardando envío en PostgreSQL: {exc}") from exc

    def list_deliveries(
        self,
        *,
        provider: str | None = None,
        recipient_email: str | None = None,
        active_only: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: dict[str, Any] = {"limit": max(1, min(limit, 200))}
        if provider:
            clauses.append("provider = %(provider)s")
            params["provider"] = provider
        if recipient_email:
            clauses.append("recipient_email = %(recipient_email)s")
            params["recipient_email"] = recipient_email
        if active_only:
            clauses.append("status = 'sent' AND (expires_at IS NULL OR expires_at > clock_timestamp())")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                id, created_at, actor, via_agent, provider, action,
                resource_name, recipient_email, recipient_kind,
                vault_item_id, bw_send_id, pin_protected, max_views,
                expires_at, mail_driver, status, revoked_at, revoked_by
            FROM public.credential_deliveries
            {where_sql}
            ORDER BY created_at DESC
            LIMIT %(limit)s
        """
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql, params)
                return [dict(r) for r in cur.fetchall()]
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Error consultando historial de envíos: {exc}") from exc

    def get_delivery(self, delivery_id: UUID) -> dict[str, Any] | None:
        sql = "SELECT * FROM public.credential_deliveries WHERE id = %(id)s"
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"id": delivery_id})
                row = cur.fetchone()
                return dict(row) if row else None
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Error buscando envío '{delivery_id}': {exc}") from exc

    def mark_revoked(self, *, delivery_id: UUID, actor: str, reason: str | None = None) -> dict[str, Any]:
        sql = """
            UPDATE public.credential_deliveries
            SET status = 'revoked',
                revoked_at = clock_timestamp(),
                revoked_by = %(actor)s,
                revoke_reason = %(reason)s
            WHERE id = %(id)s
            RETURNING id, provider, resource_name, recipient_email, bw_send_id, status, revoked_at, revoked_by
        """
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql, {"id": delivery_id, "actor": actor, "reason": reason})
                row = cur.fetchone()
                conn.commit()
                if not row:
                    raise AuditDatabaseError(f"No existe el delivery_id '{delivery_id}'.")
                return dict(row)
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Error marcando revocación en PostgreSQL: {exc}") from exc

    def record_audit_event(
        self,
        *,
        actor: str,
        via_agent: bool,
        provider: str,
        operation: str,
        target: str,
        dry_run: bool = False,
        result_status: str = "ok",
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> int:
        sql = """
            INSERT INTO public.infra_audit_events (
                actor, via_agent, provider, operation, target,
                dry_run, result_status, error_code, details
            ) VALUES (
                %(actor)s, %(via_agent)s, %(provider)s, %(operation)s, %(target)s,
                %(dry_run)s, %(result_status)s, %(error_code)s, %(details)s
            )
            RETURNING id
        """
        params = {
            "actor": actor,
            "via_agent": via_agent,
            "provider": provider,
            "operation": operation,
            "target": target,
            "dry_run": dry_run,
            "result_status": result_status,
            "error_code": error_code,
            "details": Jsonb(details or {}),
        }
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
                conn.commit()
                return int(row["id"]) if row else 0
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Error registrando evento de auditoría: {exc}") from exc

    def list_audit_events(
        self,
        *,
        provider: str | None = None,
        actor: str | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: dict[str, Any] = {"limit": max(1, min(limit, 200))}
        if provider:
            clauses.append("provider = %(provider)s")
            params["provider"] = provider
        if actor:
            clauses.append("actor = %(actor)s")
            params["actor"] = actor
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, created_at, actor, via_agent, provider, operation, target, dry_run, result_status, error_code
            FROM public.infra_audit_events
            {where_sql}
            ORDER BY created_at DESC
            LIMIT %(limit)s
        """
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(sql, params)
                return [dict(r) for r in cur.fetchall()]
        except psycopg.Error as exc:
            raise AuditDatabaseError(f"Error listando auditoría: {exc}") from exc
