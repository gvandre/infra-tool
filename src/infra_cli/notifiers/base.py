from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import html
from typing import Protocol

from pydantic import SecretStr


class MailDeliveryError(RuntimeError):
    """Error enviando correo de notificación."""


@dataclass(frozen=True)
class MailPayload:
    to_email: str
    subject: str
    text_body: SecretStr
    html_body: SecretStr


class MailNotifier(Protocol):
    driver_name: str

    def send(self, payload: MailPayload) -> str:
        """Envía el mensaje y retorna el message_id."""
        ...


def build_external_send_email(
    *,
    to_email: str,
    service_label: str,
    resource_name: str,
    send_url: SecretStr,
    expires_at: datetime,
    max_views: int,
    pin_protected: bool,
) -> MailPayload:
    """Construye correo para destinatario externo con link cifrado Bitwarden Send."""
    exp_str = expires_at.strftime("%Y-%m-%d %H:%M UTC")
    url_raw = send_url.get_secret_value()
    safe_service = html.escape(service_label)
    safe_resource = html.escape(resource_name)
    safe_url = html.escape(url_raw, quote=True)

    pin_txt = (
        "\nNOTA: Este enlace está protegido con un código PIN adicional que recibirás "
        "por un canal separado.\n"
        if pin_protected
        else ""
    )
    pin_html = (
        "<p style='color:#92400e;background:#fef3c7;padding:10px;border-radius:6px;'>"
        "<strong>Protección con PIN:</strong> Este enlace requiere un PIN adicional "
        "que recibirás por un canal separado.</p>"
        if pin_protected
        else ""
    )

    text_content = (
        f"Hola,\n\n"
        f"Se han generado credenciales de acceso para {service_label} ({resource_name}).\n\n"
        f"Enlace seguro de única visualización (cifrado de extremo a extremo):\n"
        f"{url_raw}\n"
        f"{pin_txt}\n"
        f"- Límite de aperturas: {max_views}\n"
        f"- Expira automáticamente: {exp_str}\n\n"
        f"Guarda la credencial en un gestor seguro al abrir el enlace, ya que se autodestruirá.\n"
    )

    html_content = f"""<!doctype html>
<html lang="es">
  <body style="font-family:system-ui,-apple-system,sans-serif;color:#111827;line-height:1.5;max-width:580px;margin:0 auto;padding:24px;">
    <h2 style="margin-top:0;color:#0f172a;">Credenciales seguras: {safe_service}</h2>
    <p>Se ha preparado el acceso para el recurso <strong>{safe_resource}</strong>.</p>
    <p style="margin:24px 0;">
      <a href="{safe_url}" style="background:#2563eb;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:6px;display:inline-block;font-weight:600;">
        Ver credencial cifrada
      </a>
    </p>
    {pin_html}
    <ul style="color:#4b5563;font-size:14px;">
      <li><strong>Aperturas máximas permitidas:</strong> {max_views}</li>
      <li><strong>Expiración automática:</strong> {exp_str}</li>
    </ul>
    <p style="color:#6b7280;font-size:13px;margin-top:24px;border-top:1px solid #e5e7eb;padding-top:12px;">
      Por seguridad, nunca enviamos contraseñas ni API keys en texto plano por correo electrónico.
    </p>
  </body>
</html>"""

    return MailPayload(
        to_email=to_email,
        subject=f"[Acceso Seguro] Credenciales {service_label} - {resource_name}",
        text_body=SecretStr(text_content),
        html_body=SecretStr(html_content),
    )


def build_internal_vault_notice_email(
    *,
    to_email: str,
    service_label: str,
    resource_name: str,
    vault_item_id: str,
    actor: str,
    send_url: SecretStr | None = None,
    expires_at: datetime | None = None,
) -> MailPayload:
    """Construye aviso para miembros internos del equipo (3 personas)."""
    safe_service = html.escape(service_label)
    safe_resource = html.escape(resource_name)
    safe_item = html.escape(vault_item_id)
    safe_actor = html.escape(actor)

    extra_txt = ""
    extra_html = ""
    if send_url and expires_at:
        exp_str = expires_at.strftime("%Y-%m-%d %H:%M UTC")
        u_raw = send_url.get_secret_value()
        extra_txt = f"\nEnlace rápido Bitwarden Send (expira {exp_str}):\n{u_raw}\n"
        extra_html = (
            f"<p><a href='{html.escape(u_raw, quote=True)}'>Abrir enlace rápido Bitwarden Send</a> "
            f"(expira {exp_str})</p>"
        )

    text_content = (
        f"Aviso interno de infraestructura\n\n"
        f"- Operador: {actor}\n"
        f"- Servicio: {service_label}\n"
        f"- Recurso: {resource_name}\n"
        f"- Vaultwarden Item ID: {vault_item_id}\n"
        f"{extra_txt}\n"
        f"La credencial ya está sincronizada en la colección correspondiente de Vaultwarden.\n"
    )

    html_content = f"""<!doctype html>
<html lang="es">
  <body style="font-family:system-ui,-apple-system,sans-serif;color:#111827;max-width:580px;margin:0 auto;padding:24px;">
    <h3 style="margin-top:0;">Actualización en Vaultwarden: {safe_service}</h3>
    <ul>
      <li><strong>Operador:</strong> {safe_actor}</li>
      <li><strong>Recurso:</strong> {safe_resource}</li>
      <li><strong>Vault Item ID:</strong> <code>{safe_item}</code></li>
    </ul>
    {extra_html}
    <p style="color:#4b5563;font-size:14px;">Disponible en la Organización de Vaultwarden del equipo.</p>
  </body>
</html>"""

    return MailPayload(
        to_email=to_email,
        subject=f"[Infra Interna] {service_label}: {resource_name} actualizado",
        text_body=SecretStr(text_content),
        html_body=SecretStr(html_content),
    )
