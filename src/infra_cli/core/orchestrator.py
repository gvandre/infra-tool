from __future__ import annotations

from typing import Any, Literal
from uuid import uuid4

from pydantic import SecretStr

from infra_cli.audit.repository import AuditRepository
from infra_cli.config import Settings
from infra_cli.core.models import DeliveryReceipt
from infra_cli.core.secrets import generate_pin
from infra_cli.notifiers.base import (
    MailDeliveryError,
    MailNotifier,
    build_external_send_email,
    build_internal_vault_notice_email,
)
from infra_cli.vault.bw_client import BitwardenServeClient


class DeliveryOrchestrator:
    """
    Orquestador Zero-Secret:
    1) Guarda la credencial maestra en Vaultwarden (Colección de Organización).
    2) Genera un Bitwarden Send cifrado (con expiración, máx vistas y PIN opcional).
    3) Envía el correo por Outlook SMTP Relay (o driver activo) sin exponer el secreto en plano.
    4) Registra la entrega e historial en PostgreSQL 18 / Neon.
    """

    def __init__(
        self,
        *,
        settings: Settings,
        vault: BitwardenServeClient,
        mailer: MailNotifier,
        audit: AuditRepository,
    ) -> None:
        self._settings = settings
        self._vault = vault
        self._mailer = mailer
        self._audit = audit

    def store_and_deliver(
        self,
        *,
        provider: Literal["resend", "sftpgo", "stalwart", "wasabi", "gcp", "vault", "fly", "custom"],
        service_label: str,
        action: Literal["create", "rotate", "share"],
        resource_name: str,
        username_label: str,
        secret_value: SecretStr,
        formatted_send_body: SecretStr,
        recipient_email: str,
        recipient_kind: Literal["external", "internal"],
        ttl_hours: int,
        max_views: int,
        use_pin: bool,
        actor: str,
        via_agent: bool,
        uri: str | None = None,
        collection_id: str | None = None,
        existing_vault_item_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> DeliveryReceipt:
        delivery_id = uuid4()
        pin_secret = generate_pin(6) if use_pin else None
        extra_meta = dict(metadata or {})

        # Si hay PIN, lo guardamos en las notas del ítem en Vaultwarden para que tampoco
        # viaje nunca por stdout ni por el contexto de un agente IA.
        notes_lines = [
            f"Gestionado por infra-tools (delivery_id={delivery_id})",
            f"Destinatario: {recipient_email} ({recipient_kind})",
        ]
        if pin_secret:
            notes_lines.append(
                f"PIN de acceso para Bitwarden Send ({delivery_id}): {pin_secret.get_secret_value()}"
            )

        vault_item_id = existing_vault_item_id
        if not vault_item_id or pin_secret:
            vault_item_id = self._vault.store_credential_item(
                name=f"[{service_label}] {resource_name}",
                username=username_label,
                secret=secret_value,
                uri=uri,
                notes="\n".join(notes_lines),
                collection_id=collection_id,
            )

        send_result = self._vault.create_text_send(
            title=f"{service_label} - {resource_name}",
            formatted_secret_text=formatted_send_body,
            ttl_hours=ttl_hours,
            max_views=max_views,
            pin=pin_secret,
        )
        extra_meta["bw_mock_mode"] = send_result.mock_mode

        if recipient_kind == "external":
            mail_payload = build_external_send_email(
                to_email=recipient_email,
                service_label=service_label,
                resource_name=resource_name,
                send_url=send_result.access_url,
                expires_at=send_result.expires_at,
                max_views=max_views,
                pin_protected=use_pin,
            )
        else:
            mail_payload = build_internal_vault_notice_email(
                to_email=recipient_email,
                service_label=service_label,
                resource_name=resource_name,
                vault_item_id=vault_item_id,
                actor=actor,
                send_url=send_result.access_url,
                expires_at=send_result.expires_at,
            )

        status: Literal["sent", "failed"] = "sent"
        mail_msg_id: str | None = None
        err_msg: str | None = None
        try:
            mail_msg_id = self._mailer.send(mail_payload)
        except MailDeliveryError as exc:
            status = "failed"
            err_msg = str(exc)

        self._audit.record_delivery(
            delivery_id=delivery_id,
            actor=actor,
            via_agent=via_agent,
            provider=provider,
            action=action,
            resource_name=resource_name,
            recipient_email=recipient_email,
            recipient_kind=recipient_kind,
            vault_item_id=vault_item_id,
            bw_send_id=send_result.send_id,
            pin_protected=use_pin,
            max_views=max_views,
            expires_at=send_result.expires_at,
            mail_driver=self._mailer.driver_name,
            mail_message_id=mail_msg_id,
            status=status,
            error_message=err_msg,
            metadata=extra_meta,
        )

        self._audit.record_audit_event(
            actor=actor,
            via_agent=via_agent,
            provider=provider,
            operation=f"{action}_and_deliver",
            target=resource_name,
            dry_run=False,
            result_status="ok" if status == "sent" else "error",
            error_code="MAIL_DELIVERY_FAILED" if status == "failed" else None,
            details={
                "delivery_id": str(delivery_id),
                "recipient_email": recipient_email,
                "recipient_kind": recipient_kind,
                "vault_item_id": vault_item_id,
                "bw_send_id": send_result.send_id,
            },
        )

        pin_notice = None
        if use_pin:
            pin_notice = (
                f"PIN almacenado en las notas del ítem '{vault_item_id}' en Vaultwarden "
                "para compartirlo por canal secundario (WhatsApp/Slack)."
            )

        if status == "failed":
            raise MailDeliveryError(
                f"El recurso y el ítem en Vaultwarden ({vault_item_id}) se crearon y quedaron "
                f"registrados en PostgreSQL (delivery_id={delivery_id}), pero falló el envío "
                f"de correo: {err_msg}"
            )

        return DeliveryReceipt(
            delivery_id=delivery_id,
            status=status,
            provider=provider,
            action=action,
            resource_name=resource_name,
            recipient_email=recipient_email,
            recipient_kind=recipient_kind,
            vault_item_id=vault_item_id,
            bw_send_id=send_result.send_id,
            pin_protected=use_pin,
            operator_pin_notice=pin_notice,
            max_views=max_views,
            expires_at=send_result.expires_at,
            mail_driver=self._mailer.driver_name,
            mail_message_id=mail_msg_id,
            actor=actor,
            via_agent=via_agent,
            metadata=extra_meta,
        )
