from __future__ import annotations

from email.message import EmailMessage
from email.utils import formataddr, make_msgid
import smtplib
import ssl
from uuid import uuid4

import httpx

from infra_cli.config import Settings
from infra_cli.notifiers.base import MailDeliveryError, MailNotifier, MailPayload


class OutlookSmtpNotifier:
    """Envía notificaciones mediante Outlook / Office 365 SMTP Relay con STARTTLS."""

    driver_name = "outlook_smtp"

    def __init__(self, settings: Settings, timeout: float = 20.0) -> None:
        self._settings = settings
        self._timeout = timeout

    def send(self, payload: MailPayload) -> str:
        msg = EmailMessage()
        domain = self._settings.mail_from_email.split("@")[-1] if "@" in self._settings.mail_from_email else "local"
        msg_id = make_msgid(domain=domain)

        msg["Message-ID"] = msg_id
        msg["Subject"] = payload.subject
        msg["From"] = formataddr((self._settings.mail_from_name, self._settings.mail_from_email))
        msg["To"] = payload.to_email
        msg.set_content(payload.text_body.get_secret_value())
        msg.add_alternative(payload.html_body.get_secret_value(), subtype="html")

        try:
            with smtplib.SMTP(
                self._settings.smtp_host,
                self._settings.smtp_port,
                timeout=self._timeout,
            ) as server:
                server.ehlo()
                if self._settings.smtp_use_starttls:
                    ctx = ssl.create_default_context()
                    server.starttls(context=ctx)
                    server.ehlo()
                if self._settings.smtp_username and self._settings.smtp_password:
                    pwd = self._settings.smtp_password.get_secret_value()
                    if pwd:
                        server.login(self._settings.smtp_username, pwd)
                server.send_message(msg)
            return msg_id.strip("<>")
        except (smtplib.SMTPException, OSError) as exc:
            raise MailDeliveryError(f"Error en Outlook SMTP Relay ({self._settings.smtp_host}): {exc}") from exc


class ResendMailerNotifier:
    """Driver alternativo para enviar correos transaccionales vía API de Resend."""

    driver_name = "resend"

    def __init__(self, settings: Settings, timeout: float = 15.0) -> None:
        self._settings = settings
        self._timeout = timeout

    def send(self, payload: MailPayload) -> str:
        if not self._settings.resend_master_api_key:
            raise MailDeliveryError("RESEND_MASTER_API_KEY no está configurada para MAIL_DRIVER=resend.")
        token = self._settings.resend_master_api_key.get_secret_value()
        body = {
            "from": f"{self._settings.mail_from_name} <{self._settings.mail_from_email}>",
            "to": [payload.to_email],
            "subject": payload.subject,
            "text": payload.text_body.get_secret_value(),
            "html": payload.html_body.get_secret_value(),
        }
        try:
            with httpx.Client(
                base_url=self._settings.resend_base_url.rstrip("/"),
                headers={"Authorization": f"Bearer {token}"},
                timeout=self._timeout,
            ) as client:
                res = client.post("/emails", json=body)
                res.raise_for_status()
                return str(res.json().get("id", f"resend-{uuid4().hex[:10]}"))
        except httpx.HTTPError as exc:
            raise MailDeliveryError(f"Error enviando correo vía Resend API: {exc}") from exc


class NoopMailNotifier:
    """Driver sin envío externo (útil en laboratorio local antes de conectar SMTP)."""

    driver_name = "none"

    def send(self, payload: MailPayload) -> str:
        return f"noop-{uuid4().hex[:12]}"


def get_mail_notifier(settings: Settings) -> MailNotifier:
    if settings.mail_driver == "outlook_smtp":
        return OutlookSmtpNotifier(settings)
    if settings.mail_driver == "resend":
        return ResendMailerNotifier(settings)
    return NoopMailNotifier()
