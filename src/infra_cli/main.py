from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from uuid import UUID, uuid4

from pydantic import SecretStr
import typer

from infra_cli.audit.repository import AuditDatabaseError, AuditRepository
from infra_cli.config import Settings, get_settings
from infra_cli.core.models import CliResponse, DeliveryReceipt, emit_response
from infra_cli.core.orchestrator import DeliveryOrchestrator
from infra_cli.core.secrets import generate_secret, parse_ttl_hours
from infra_cli.notifiers.base import MailDeliveryError, build_external_send_email
from infra_cli.notifiers.drivers import get_mail_notifier
from infra_cli.providers.gcp_iam import GcpIamAdminClient, GcpProviderError
from infra_cli.providers.resend_admin import ResendAdminClient, ResendProviderError
from infra_cli.providers.sftpgo import SftpGoAdminClient, SftpGoProviderError
from infra_cli.providers.stalwart import StalwartAdminClient, StalwartProviderError
from infra_cli.providers.wasabi import WasabiIamClient, WasabiProviderError
from infra_cli.vault.bw_client import BitwardenServeClient, VaultError

app = typer.Typer(
    name="infra",
    help="CLI Agent-First para administrar Resend, SFTPGo, Vaultwarden y auditoría de credenciales.",
    no_args_is_help=True,
)
resend_app = typer.Typer(help="Administración de API Keys y dominios en Resend.", no_args_is_help=True)
resend_keys_app = typer.Typer(help="Gestión de API Keys en Resend.", no_args_is_help=True)
resend_domains_app = typer.Typer(help="Gestión de dominios en Resend.", no_args_is_help=True)
sftp_app = typer.Typer(help="Administración de usuarios y accesos en SFTPGo.", no_args_is_help=True)
stalwart_app = typer.Typer(help="Administración de cuentas y principals en Stalwart Mail Server.", no_args_is_help=True)
wasabi_app = typer.Typer(help="Administración de usuarios y llaves IAM en Wasabi.", no_args_is_help=True)
gcp_app = typer.Typer(help="Administración de Service Accounts y roles IAM en GCP.", no_args_is_help=True)
send_app = typer.Typer(help="Envío seguro de credenciales existentes desde Vaultwarden.", no_args_is_help=True)
vault_app = typer.Typer(help="Gestión directa de ítems en la bóveda de Bitwarden / Vaultwarden.", no_args_is_help=True)
deliveries_app = typer.Typer(help="Historial y revocación de envíos de credenciales.", no_args_is_help=True)
audit_app = typer.Typer(help="Bitácora general de auditoría en PostgreSQL.", no_args_is_help=True)

resend_app.add_typer(resend_keys_app, name="keys")
resend_app.add_typer(resend_domains_app, name="domains")
app.add_typer(resend_app, name="resend")
app.add_typer(sftp_app, name="sftp")
app.add_typer(stalwart_app, name="stalwart")
app.add_typer(wasabi_app, name="wasabi")
app.add_typer(gcp_app, name="gcp")
app.add_typer(send_app, name="send")
app.add_typer(vault_app, name="vault")
app.add_typer(deliveries_app, name="deliveries")
app.add_typer(audit_app, name="audit")


@dataclass
class RuntimeContext:
    settings: Settings
    as_json: bool
    dry_run: bool
    actor: str
    via_agent: bool


def _ctx(ctx: typer.Context) -> RuntimeContext:
    return ctx.obj  # type: ignore[return-value]


def _fail(
    rt: RuntimeContext,
    command: str,
    code: str,
    message: str,
    remediation: str | None = None,
    exit_code: int = 1,
) -> None:
    emit_response(
        CliResponse(
            ok=False,
            command=command,
            dry_run=rt.dry_run,
            error_code=code,
            message=message,
            remediation=remediation,
        ),
        as_json=rt.as_json,
    )
    raise typer.Exit(code=exit_code)


@app.callback()
def main_callback(
    ctx: typer.Context,
    as_json: bool = typer.Option(
        False,
        "--json",
        envvar="INFRA_JSON",
        help="Emite salida estructurada JSON (recomendado para agentes IA).",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Simula la operación sin mutar proveedores ni enviar correos.",
    ),
    actor: str | None = typer.Option(
        None,
        "--actor",
        help="Identificador del miembro del equipo que ejecuta la acción.",
    ),
    via_agent: bool = typer.Option(
        False,
        "--agent",
        envvar="INFRA_VIA_AGENT",
        help="Marca en auditoría que el comando fue invocado mediante un agente IA.",
    ),
) -> None:
    settings = get_settings()
    ctx.obj = RuntimeContext(
        settings=settings,
        as_json=as_json,
        dry_run=dry_run,
        actor=actor or settings.infra_actor,
        via_agent=via_agent,
    )


# ============================================================================
# STATUS & HEALTH
# ============================================================================
@app.command("status")
def status_cmd(ctx: typer.Context) -> None:
    """Verifica conexión con PostgreSQL 18 / Neon, `bw serve` (Vaultwarden) y canal SMTP."""
    rt = _ctx(ctx)
    audit = AuditRepository(rt.settings)
    vault = BitwardenServeClient(rt.settings)

    report: dict[str, object] = {
        "actor": rt.actor,
        "mail_driver": rt.settings.mail_driver,
        "smtp_host": rt.settings.smtp_host if rt.settings.mail_driver == "outlook_smtp" else None,
        "bw_mock_mode": rt.settings.bw_mock_mode,
    }
    ok = True
    try:
        report["database"] = audit.check_health()
    except AuditDatabaseError as exc:
        ok = False
        report["database"] = {"status": "error", "detail": str(exc)}

    try:
        report["vault"] = vault.status()
    except VaultError as exc:
        report["vault"] = {
            "status": "unreachable",
            "detail": str(exc),
            "hint": "Ejecuta `bw serve` localmente o activa BW_MOCK_MODE=true para pruebas locales.",
        }

    emit_response(
        CliResponse(
            ok=ok,
            command="infra status",
            dry_run=rt.dry_run,
            data=report,
            error_code=None if ok else "DEPENDENCY_UNAVAILABLE",
            message=None if ok else "PostgreSQL no está disponible.",
            remediation=None if ok else "Levanta la base con `docker compose up -d postgres`.",
        ),
        as_json=rt.as_json,
    )
    if not ok:
        raise typer.Exit(code=1)


# ============================================================================
# SFTPGO COMMANDS
# ============================================================================
@sftp_app.command("list-users")
def sftp_list_users(
    ctx: typer.Context,
    limit: int = typer.Option(50, "--limit", help="Máximo de usuarios a listar."),
) -> None:
    """Lista usuarios registrados en SFTPGo (sin exponer hashes ni secretos)."""
    rt = _ctx(ctx)
    client = SftpGoAdminClient(rt.settings)
    try:
        users = client.list_users(limit=limit)
        emit_response(
            CliResponse(ok=True, command="infra sftp list-users", data=users),
            as_json=rt.as_json,
        )
    except SftpGoProviderError as exc:
        _fail(
            rt,
            "infra sftp list-users",
            "SFTPGO_API_ERROR",
            str(exc),
            "Verifica SFTPGO_BASE_URL o levanta el lab local con `docker compose --profile lab up -d sftpgo`.",
        )


@sftp_app.command("create-user")
def sftp_create_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Nombre de usuario SFTP."),
    to_email: str = typer.Option(..., "--to", help="Correo destinatario del enlace seguro."),
    external: bool = typer.Option(
        True,
        "--external/--internal",
        help="Define si el destinatario es un cliente externo o interno del equipo.",
    ),
    home_dir: str | None = typer.Option(None, "--home-dir", help="Directorio raíz en SFTPGo."),
    quota_mb: int = typer.Option(0, "--quota-mb", help="Cuota en MB (0 = sin límite)."),
    ttl: str = typer.Option("48h", "--ttl", help="Expiración del Bitwarden Send (ej. 24h, 48h, 72h)."),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10, help="Aperturas máximas del link."),
    pin: bool = typer.Option(False, "--pin", help="Protege el Bitwarden Send con un PIN adicional."),
) -> None:
    """Crea un usuario en SFTPGo con clave de 32 chars, la guarda en Vaultwarden y envía un Send."""
    rt = _ctx(ctx)
    cmd = "infra sftp create-user"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"

    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data=DeliveryReceipt(
                    delivery_id=uuid4(),
                    status="dry_run",
                    provider="sftpgo",
                    action="create",
                    resource_name=username,
                    recipient_email=to_email,
                    recipient_kind=recipient_kind,
                    pin_protected=pin,
                    max_views=max_views,
                    mail_driver=rt.settings.mail_driver,
                    actor=rt.actor,
                    via_agent=rt.via_agent,
                    metadata={"quota_mb": quota_mb, "ttl_hours": ttl_hours},
                ),
            ),
            as_json=rt.as_json,
        )
        return

    password = generate_secret(32)
    sftp = SftpGoAdminClient(rt.settings)
    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        created = sftp.create_user(
            username=username,
            password=password,
            home_dir=home_dir,
            quota_mb=quota_mb,
        )
        send_body = SecretStr(
            f"Servicio: SFTPGo\n"
            f"Servidor: {rt.settings.sftpgo_base_url}\n"
            f"Usuario: {username}\n"
            f"Contraseña: {password.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="sftpgo",
            service_label="SFTPGo",
            action="create",
            resource_name=username,
            username_label=username,
            secret_value=password,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            uri=rt.settings.sftpgo_base_url,
            collection_id=rt.settings.bw_collection_sftpgo_id,
            metadata=created,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (SftpGoProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "SFTP_PROVISION_FAILED", str(exc))


@sftp_app.command("rotate-password")
def sftp_rotate_password(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Usuario existente en SFTPGo."),
    to_email: str = typer.Option(..., "--to", help="Correo destinatario de la nueva credencial."),
    external: bool = typer.Option(True, "--external/--internal"),
    ttl: str = typer.Option("48h", "--ttl"),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin"),
) -> None:
    """Rota la contraseña de un usuario SFTPGo, actualiza Vaultwarden y entrega el nuevo link."""
    rt = _ctx(ctx)
    cmd = "infra sftp rotate-password"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={"username": username, "to": to_email, "recipient_kind": recipient_kind, "ttl_hours": ttl_hours},
            ),
            as_json=rt.as_json,
        )
        return

    new_password = generate_secret(32)
    sftp = SftpGoAdminClient(rt.settings)
    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        sftp.rotate_password(username=username, new_password=new_password)
        send_body = SecretStr(
            f"Servicio: SFTPGo (Rotación de credencial)\n"
            f"Usuario: {username}\n"
            f"Nueva contraseña: {new_password.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="sftpgo",
            service_label="SFTPGo",
            action="rotate",
            resource_name=username,
            username_label=username,
            secret_value=new_password,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            uri=rt.settings.sftpgo_base_url,
            collection_id=rt.settings.bw_collection_sftpgo_id,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (SftpGoProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "SFTP_ROTATE_FAILED", str(exc))


@sftp_app.command("disable-user")
def sftp_disable_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Usuario SFTPGo a deshabilitar."),
) -> None:
    """Deshabilita inmediatamente el acceso de un usuario en SFTPGo y audita la acción."""
    rt = _ctx(ctx)
    cmd = "infra sftp disable-user"
    if rt.dry_run:
        emit_response(
            CliResponse(ok=True, command=cmd, dry_run=True, data={"username": username, "target_status": "disabled"}),
            as_json=rt.as_json,
        )
        return

    sftp = SftpGoAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        res = sftp.set_user_status(username=username, enabled=False)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider="sftpgo",
            operation="disable_user",
            target=username,
            result_status="ok",
        )
        emit_response(CliResponse(ok=True, command=cmd, data=res), as_json=rt.as_json)
    except (SftpGoProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "SFTP_DISABLE_FAILED", str(exc))


# ============================================================================
# STALWART MAIL SERVER COMMANDS
# ============================================================================
@stalwart_app.command("list-users")
def stalwart_list_users(
    ctx: typer.Context,
    limit: int = typer.Option(50, "--limit", help="Máximo de cuentas a listar."),
    principal_type: str | None = typer.Option(
        "User",
        "--type",
        help="Tipo de cuenta a filtrar en Stalwart 0.16+ (User, Group, MailingList, etc.).",
    ),
) -> None:
    """Lista cuentas registradas en Stalwart (sin exponer secretos ni hashes)."""
    rt = _ctx(ctx)
    client = StalwartAdminClient(rt.settings)
    try:
        users = client.list_users(limit=limit, principal_type=principal_type)
        emit_response(
            CliResponse(ok=True, command="infra stalwart list-users", data=users),
            as_json=rt.as_json,
        )
    except StalwartProviderError as exc:
        _fail(
            rt,
            "infra stalwart list-users",
            "STALWART_API_ERROR",
            str(exc),
            "Verifica STALWART_BASE_URL y STALWART_API_TOKEN (o STALWART_ADMIN_USER / STALWART_ADMIN_PASSWORD) en .env.",
        )


@stalwart_app.command("create-user")
def stalwart_create_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Nombre del principal en Stalwart."),
    email: str = typer.Option(..., "--email", "-e", help="Dirección de correo principal de la cuenta."),
    aliases: list[str] | None = typer.Option(
        None,
        "--alias",
        help="Alias de correo adicionales (puede repetirse).",
    ),
    to_email: str | None = typer.Option(None, "--to", help="Correo destinatario del enlace seguro."),
    external: bool = typer.Option(
        True,
        "--external/--internal",
        help="Define si el destinatario es externo o interno del equipo.",
    ),
    description: str | None = typer.Option(None, "--description", help="Descripción opcional de la cuenta."),
    quota_mb: int = typer.Option(0, "--quota-mb", help="Cuota de buzón en MB (0 = sin límite)."),
    ttl: str = typer.Option("48h", "--ttl", help="Expiración del Bitwarden Send (ej. 24h, 48h, 72h)."),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10, help="Aperturas máximas del link."),
    pin: bool = typer.Option(False, "--pin", help="Protege el Bitwarden Send con un PIN adicional."),
    no_vault: bool = typer.Option(
        False,
        "--no-vault",
        help="Solo uso humano (bloqueado con --agent): omite Vaultwarden/correo e imprime la clave en consola.",
    ),
) -> None:
    """Crea una cuenta en Stalwart con clave de 32 chars, la guarda en Vaultwarden y envía un Send."""
    rt = _ctx(ctx)
    cmd = "infra stalwart create-user"
    if no_vault and rt.via_agent:
        _fail(
            rt,
            cmd,
            "FORBIDDEN_IN_AGENT_MODE",
            "La opción --no-vault está bloqueada cuando se ejecuta con --agent.",
            "Usa el flujo estándar con --to para entregar credenciales vía Vaultwarden.",
        )
        return
    if not no_vault and not to_email:
        _fail(
            rt,
            cmd,
            "MISSING_RECIPIENT",
            "Debes indicar --to <correo> (o usar --no-vault en terminal humana).",
        )
        return

    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    emails = [email, *(aliases or [])]

    if rt.dry_run:
        if no_vault:
            emit_response(
                CliResponse(
                    ok=True,
                    command=cmd,
                    dry_run=True,
                    data={
                        "provider": "stalwart",
                        "action": "create",
                        "username": username,
                        "emails": emails,
                        "quota_mb": quota_mb,
                        "mode": "no_vault_console",
                    },
                ),
                as_json=rt.as_json,
            )
            return
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data=DeliveryReceipt(
                    delivery_id=uuid4(),
                    status="dry_run",
                    provider="stalwart",
                    action="create",
                    resource_name=username,
                    recipient_email=to_email or "",
                    recipient_kind=recipient_kind,
                    pin_protected=pin,
                    max_views=max_views,
                    mail_driver=rt.settings.mail_driver,
                    actor=rt.actor,
                    via_agent=rt.via_agent,
                    metadata={"emails": emails, "quota_mb": quota_mb, "ttl_hours": ttl_hours},
                ),
            ),
            as_json=rt.as_json,
        )
        return

    password = generate_secret(32)
    stalwart = StalwartAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)

    try:
        created = stalwart.create_user(
            username=username,
            password=password,
            emails=emails,
            description=description,
            quota_mb=quota_mb,
        )
        if no_vault:
            audit.record_audit_event(
                actor=rt.actor,
                via_agent=False,
                provider="stalwart",
                operation="create_no_vault",
                target=username,
                result_status="ok",
                details={"emails": emails, "quota_mb": quota_mb},
            )
            emit_response(
                CliResponse(
                    ok=True,
                    command=cmd,
                    data={
                        "id": created.get("id"),
                        "server": rt.settings.stalwart_base_url,
                        "username": username,
                        "email": email,
                        "aliases": aliases or [],
                        "quota_mb": quota_mb,
                        "password": password.get_secret_value(),
                    },
                ),
                as_json=rt.as_json,
            )
            return

        vault = BitwardenServeClient(rt.settings)
        mailer = get_mail_notifier(rt.settings)
        orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)
        send_body = SecretStr(
            f"Servicio: Stalwart Mail Server\n"
            f"Servidor: {rt.settings.stalwart_base_url}\n"
            f"Usuario: {username}\n"
            f"Correo: {email}\n"
            f"Contraseña: {password.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="stalwart",
            service_label="Stalwart Mail",
            action="create",
            resource_name=username,
            username_label=email,
            secret_value=password,
            formatted_send_body=send_body,
            recipient_email=to_email or "",
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            uri=rt.settings.stalwart_base_url,
            collection_id=rt.settings.bw_collection_stalwart_id,
            metadata=created,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (StalwartProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "STALWART_PROVISION_FAILED", str(exc))


@stalwart_app.command("rotate-password")
def stalwart_rotate_password(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Usuario/principal existente en Stalwart."),
    to_email: str | None = typer.Option(None, "--to", help="Correo destinatario de la nueva credencial."),
    external: bool = typer.Option(True, "--external/--internal"),
    ttl: str = typer.Option("48h", "--ttl"),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin"),
    no_vault: bool = typer.Option(
        False,
        "--no-vault",
        help="Solo uso humano (bloqueado con --agent): omite Vaultwarden/correo e imprime la clave en consola.",
    ),
) -> None:
    """Rota la contraseña de una cuenta en Stalwart, actualiza Vaultwarden y entrega el nuevo link."""
    rt = _ctx(ctx)
    cmd = "infra stalwart rotate-password"
    if no_vault and rt.via_agent:
        _fail(
            rt,
            cmd,
            "FORBIDDEN_IN_AGENT_MODE",
            "La opción --no-vault está bloqueada cuando se ejecuta con --agent.",
            "Usa el flujo estándar con --to para entregar credenciales vía Vaultwarden.",
        )
        return
    if not no_vault and not to_email:
        _fail(
            rt,
            cmd,
            "MISSING_RECIPIENT",
            "Debes indicar --to <correo> (o usar --no-vault en terminal humana).",
        )
        return

    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={
                    "username": username,
                    "to": to_email,
                    "recipient_kind": recipient_kind,
                    "ttl_hours": ttl_hours,
                    "mode": "no_vault_console" if no_vault else "vault_send",
                },
            ),
            as_json=rt.as_json,
        )
        return

    new_password = generate_secret(32)
    stalwart = StalwartAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)

    try:
        stalwart.rotate_password(username=username, new_password=new_password)
        if no_vault:
            audit.record_audit_event(
                actor=rt.actor,
                via_agent=False,
                provider="stalwart",
                operation="rotate_no_vault",
                target=username,
                result_status="ok",
            )
            emit_response(
                CliResponse(
                    ok=True,
                    command=cmd,
                    data={
                        "server": rt.settings.stalwart_base_url,
                        "username": username,
                        "password": new_password.get_secret_value(),
                    },
                ),
                as_json=rt.as_json,
            )
            return

        vault = BitwardenServeClient(rt.settings)
        mailer = get_mail_notifier(rt.settings)
        orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)
        send_body = SecretStr(
            f"Servicio: Stalwart Mail Server (Rotación de credencial)\n"
            f"Usuario: {username}\n"
            f"Nueva contraseña: {new_password.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="stalwart",
            service_label="Stalwart Mail",
            action="rotate",
            resource_name=username,
            username_label=username,
            secret_value=new_password,
            formatted_send_body=send_body,
            recipient_email=to_email or "",
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            uri=rt.settings.stalwart_base_url,
            collection_id=rt.settings.bw_collection_stalwart_id,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (StalwartProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "STALWART_ROTATE_FAILED", str(exc))


def _stalwart_set_status(ctx: typer.Context, username: str, *, enabled: bool) -> None:
    rt = _ctx(ctx)
    action_name = "enable" if enabled else "disable"
    cmd = f"infra stalwart {action_name}-user"
    target_status = "enabled" if enabled else "disabled"

    if rt.dry_run:
        emit_response(
            CliResponse(ok=True, command=cmd, dry_run=True, data={"username": username, "target_status": target_status}),
            as_json=rt.as_json,
        )
        return

    stalwart = StalwartAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        res = stalwart.set_user_status(username=username, enabled=enabled)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider="stalwart",
            operation=f"{action_name}_user",
            target=username,
            result_status="ok",
        )
        emit_response(CliResponse(ok=True, command=cmd, data=res), as_json=rt.as_json)
    except (StalwartProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, f"STALWART_{action_name.upper()}_FAILED", str(exc))


@stalwart_app.command("disable-user")
def stalwart_disable_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Cuenta Stalwart a deshabilitar."),
) -> None:
    """Deshabilita inmediatamente el acceso de una cuenta en Stalwart y audita la acción."""
    _stalwart_set_status(ctx, username, enabled=False)


@stalwart_app.command("enable-user")
def stalwart_enable_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", "-u", help="Cuenta Stalwart a habilitar."),
) -> None:
    """Rehabilita el acceso de una cuenta previamente deshabilitada en Stalwart."""
    _stalwart_set_status(ctx, username, enabled=True)


# ============================================================================
# RESEND ADMIN COMMANDS
# ============================================================================
@resend_keys_app.command("list")
def resend_keys_list(ctx: typer.Context) -> None:
    """Lista las API keys existentes en Resend (solo metadatos seguros, sin tokens)."""
    rt = _ctx(ctx)
    client = ResendAdminClient(rt.settings)
    try:
        keys = client.list_api_keys()
        emit_response(CliResponse(ok=True, command="infra resend keys list", data=keys), as_json=rt.as_json)
    except ResendProviderError as exc:
        _fail(rt, "infra resend keys list", "RESEND_API_ERROR", str(exc), "Configura RESEND_MASTER_API_KEY en .env.")


@resend_keys_app.command("create")
def resend_keys_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", "-n", help="Nombre descriptivo de la API key (ej. app-prod)."),
    to_email: str = typer.Option(..., "--to", help="Destinatario del enlace seguro o aviso interno."),
    permission: Literal["sending_access", "full_access"] = typer.Option(
        "sending_access",
        "--permission",
        help="Nivel de privilegio de la API key en Resend.",
    ),
    domain_id: str | None = typer.Option(None, "--domain-id", help="Restringe envío a un domain_id específico."),
    external: bool = typer.Option(
        False,
        "--external/--internal",
        help="Por defecto interno (equipo), usa --external para entregar a terceros.",
    ),
    ttl: str = typer.Option("48h", "--ttl", help="Expiración del enlace Bitwarden Send."),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin", help="Protege el Send con PIN adicional."),
) -> None:
    """Crea una API key en Resend, la guarda en Vaultwarden y la comparte sin exponer el token."""
    rt = _ctx(ctx)
    cmd = "infra resend keys create"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"

    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data=DeliveryReceipt(
                    delivery_id=uuid4(),
                    status="dry_run",
                    provider="resend",
                    action="create",
                    resource_name=name,
                    recipient_email=to_email,
                    recipient_kind=recipient_kind,
                    pin_protected=pin,
                    max_views=max_views,
                    mail_driver=rt.settings.mail_driver,
                    actor=rt.actor,
                    via_agent=rt.via_agent,
                    metadata={"permission": permission, "domain_id": domain_id, "ttl_hours": ttl_hours},
                ),
            ),
            as_json=rt.as_json,
        )
        return

    resend = ResendAdminClient(rt.settings)
    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        created = resend.create_api_key(name=name, permission=permission, domain_id=domain_id)
        send_body = SecretStr(
            f"Servicio: Resend API Key\n"
            f"Nombre: {created.name}\n"
            f"Key ID: {created.key_id}\n"
            f"Permiso: {created.permission}\n"
            f"RESEND_API_KEY={created.token.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="resend",
            service_label="Resend API",
            action="create",
            resource_name=created.name,
            username_label=created.key_id,
            secret_value=created.token,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            uri="https://resend.com/api-keys",
            collection_id=rt.settings.bw_collection_resend_id,
            metadata={
                "resend_key_id": created.key_id,
                "permission": created.permission,
                "domain_id": created.domain_id,
            },
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (ResendProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "RESEND_CREATE_KEY_FAILED", str(exc))


@resend_keys_app.command("revoke")
def resend_keys_revoke(
    ctx: typer.Context,
    key_id: str = typer.Option(..., "--id", help="ID de la API key en Resend a eliminar."),
) -> None:
    """Revoca una API key en Resend y registra el evento en PostgreSQL."""
    rt = _ctx(ctx)
    cmd = "infra resend keys revoke"
    if rt.dry_run:
        emit_response(
            CliResponse(ok=True, command=cmd, dry_run=True, data={"key_id": key_id, "action": "revoke"}),
            as_json=rt.as_json,
        )
        return

    resend = ResendAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        resend.revoke_api_key(key_id)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider="resend",
            operation="revoke_api_key",
            target=key_id,
            result_status="ok",
        )
        emit_response(
            CliResponse(ok=True, command=cmd, data={"key_id": key_id, "status": "revoked"}),
            as_json=rt.as_json,
        )
    except (ResendProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "RESEND_REVOKE_FAILED", str(exc))


@resend_domains_app.command("list")
def resend_domains_list(ctx: typer.Context) -> None:
    """Lista dominios configurados en Resend y su estado DNS."""
    rt = _ctx(ctx)
    client = ResendAdminClient(rt.settings)
    try:
        domains = client.list_domains()
        emit_response(CliResponse(ok=True, command="infra resend domains list", data=domains), as_json=rt.as_json)
    except ResendProviderError as exc:
        _fail(rt, "infra resend domains list", "RESEND_API_ERROR", str(exc))


@resend_domains_app.command("verify")
def resend_domains_verify(
    ctx: typer.Context,
    domain_id: str = typer.Option(..., "--id", help="ID del dominio en Resend."),
) -> None:
    """Dispara la verificación DNS de un dominio en Resend."""
    rt = _ctx(ctx)
    cmd = "infra resend domains verify"
    if rt.dry_run:
        emit_response(CliResponse(ok=True, command=cmd, dry_run=True, data={"domain_id": domain_id}), as_json=rt.as_json)
        return

    client = ResendAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        result = client.verify_domain(domain_id)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider="resend",
            operation="verify_domain",
            target=domain_id,
            result_status="ok",
        )
        emit_response(CliResponse(ok=True, command=cmd, data=result), as_json=rt.as_json)
    except (ResendProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "RESEND_VERIFY_DOMAIN_FAILED", str(exc))


# ============================================================================
# SHARE EXISTING VAULT ITEM (`infra send from-vault`)
# ============================================================================
@send_app.command("from-vault")
def send_from_vault(
    ctx: typer.Context,
    item_id: str = typer.Option(..., "--item-id", help="ID del ítem existente en Vaultwarden."),
    to_email: str = typer.Option(..., "--to", help="Correo del destinatario."),
    external: bool = typer.Option(True, "--external/--internal"),
    ttl: str = typer.Option("48h", "--ttl"),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin"),
) -> None:
    """Comparte una credencial existente en Vaultwarden vía Bitwarden Send + Outlook SMTP."""
    rt = _ctx(ctx)
    cmd = "infra send from-vault"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={"item_id": item_id, "to": to_email, "recipient_kind": recipient_kind, "ttl_hours": ttl_hours},
            ),
            as_json=rt.as_json,
        )
        return

    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        item_name, username, secret_val = vault.get_item_secret(item_id)
        send_body = SecretStr(
            f"Credencial compartida: {item_name}\n"
            f"Usuario / ID: {username}\n"
            f"Secreto: {secret_val.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="vault",
            service_label="Vaultwarden",
            action="share",
            resource_name=item_name,
            username_label=username,
            secret_value=secret_val,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            existing_vault_item_id=item_id,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "VAULT_SHARE_FAILED", str(exc))


@send_app.command("text")
def send_text(
    ctx: typer.Context,
    title: str = typer.Option("Credenciales de acceso", "--title", help="Título visible del Bitwarden Send."),
    text: str = typer.Option(..., "--text", help="Texto a compartir (usa '-' para leer desde stdin)."),
    to_email: str | None = typer.Option(None, "--to", help="Correo opcional para enviar el enlace automáticamente."),
    ttl: str = typer.Option("48h", "--ttl", help="Tiempo de vida del enlace (ej. 24h, 48h, 7d)."),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10, help="Máximo de vistas permitidas."),
    pin: str | None = typer.Option(None, "--pin", help="Contraseña/PIN opcional para proteger el enlace."),
) -> None:
    """Crea un Bitwarden Send de texto efímero sin guardar un ítem en la bóveda."""
    import sys

    rt = _ctx(ctx)
    cmd = "infra send text"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    body_text = sys.stdin.read() if text == "-" else text
    if not body_text.strip():
        _fail(rt, cmd, "INVALID_INPUT", "El texto a enviar no puede estar vacío.")
        return

    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={
                    "title": title,
                    "to": to_email,
                    "ttl_hours": ttl_hours,
                    "max_views": max_views,
                    "pin_protected": bool(pin),
                },
            ),
            as_json=rt.as_json,
        )
        return

    vault = BitwardenServeClient(rt.settings)
    try:
        send_res = vault.create_text_send(
            title=title,
            formatted_secret_text=SecretStr(body_text),
            ttl_hours=ttl_hours,
            max_views=max_views,
            pin=SecretStr(pin) if pin else None,
        )
        mail_msg_id: str | None = None
        if to_email:
            mailer = get_mail_notifier(rt.settings)
            mail_payload = build_external_send_email(
                to_email=to_email,
                service_label="Bitwarden Send",
                resource_name=title,
                send_url=send_res.access_url,
                expires_at=send_res.expires_at,
                max_views=send_res.max_views,
                pin_protected=bool(pin),
            )
            mail_msg_id = mailer.send(mail_payload)

        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                data={
                    "send_id": send_res.send_id,
                    "access_url": send_res.access_url.get_secret_value(),
                    "expires_at": send_res.expires_at.isoformat(),
                    "max_views": send_res.max_views,
                    "pin_protected": bool(pin),
                    "to": to_email,
                    "mail_message_id": mail_msg_id,
                    "mock_mode": send_res.mock_mode,
                },
            ),
            as_json=rt.as_json,
        )
    except (VaultError, MailDeliveryError) as exc:
        _fail(rt, cmd, "VAULT_SEND_FAILED", str(exc))


@vault_app.command("save")
def vault_save(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nombre del ítem en la bóveda."),
    username: str = typer.Option(..., "--username", help="Usuario o identificador."),
    password: str = typer.Option(..., "--password", help="Contraseña o secreto (usa '-' para leer desde stdin)."),
    uri: str | None = typer.Option(None, "--uri", help="URL o endpoint asociado (opcional)."),
    notes: str | None = typer.Option(None, "--notes", help="Notas adicionales (opcional)."),
    folder: str | None = typer.Option(None, "--folder", help="Nombre o ruta del folder (ej. 'Clientes/Acme')."),
    folder_id: str | None = typer.Option(None, "--folder-id", help="UUID del folder en Bitwarden (opcional)."),
    collection_id: str | None = typer.Option(None, "--collection-id", help="ID de colección si se guarda en organización."),
) -> None:
    """Guarda una credencial (Login) en Bitwarden / Vaultwarden y devuelve su item_id."""
    import sys

    rt = _ctx(ctx)
    cmd = "infra vault save"
    raw_secret = sys.stdin.read().rstrip("\r\n") if password == "-" else password
    if not raw_secret:
        _fail(rt, cmd, "INVALID_INPUT", "La contraseña o secreto no puede estar vacía.")
        return

    if folder and folder_id:
        _fail(rt, cmd, "INVALID_INPUT", "Usa --folder o --folder-id, no ambos a la vez.")
        return

    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={
                    "name": name,
                    "username": username,
                    "uri": uri,
                    "folder": folder,
                    "folder_id": folder_id,
                    "collection_id": collection_id,
                },
            ),
            as_json=rt.as_json,
        )
        return

    vault = BitwardenServeClient(rt.settings)
    try:
        resolved_folder_id = vault.resolve_folder_id(folder) if folder else folder_id
        item_id = vault.store_credential_item(
            name=name,
            username=username,
            secret=SecretStr(raw_secret),
            uri=uri,
            notes=notes,
            collection_id=collection_id,
            folder_id=resolved_folder_id,
        )
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                data={
                    "item_id": item_id,
                    "name": name,
                    "username": username,
                    "uri": uri,
                    "folder": folder,
                    "folder_id": resolved_folder_id,
                    "collection_id": collection_id,
                    "mock_mode": rt.settings.bw_mock_mode,
                },
            ),
            as_json=rt.as_json,
        )
    except VaultError as exc:
        _fail(rt, cmd, "VAULT_SAVE_FAILED", str(exc))


# ============================================================================
# DELIVERIES HISTORY & REVOCATION
# ============================================================================
@deliveries_app.command("list")
def deliveries_list(
    ctx: typer.Context,
    provider: str | None = typer.Option(None, "--provider", help="Filtra por proveedor (resend, sftpgo, vault)."),
    to_email: str | None = typer.Option(None, "--to", help="Filtra por correo destinatario."),
    active_only: bool = typer.Option(False, "--active-only", help="Solo enlaces vigentes no revocados."),
    limit: int = typer.Option(20, "--limit", min=1, max=200),
) -> None:
    """Consulta en PostgreSQL el historial compartido de envíos de credenciales."""
    rt = _ctx(ctx)
    audit = AuditRepository(rt.settings)
    try:
        rows = audit.list_deliveries(
            provider=provider,
            recipient_email=to_email,
            active_only=active_only,
            limit=limit,
        )
        emit_response(CliResponse(ok=True, command="infra deliveries list", data=rows), as_json=rt.as_json)
    except AuditDatabaseError as exc:
        _fail(
            rt,
            "infra deliveries list",
            "DB_QUERY_FAILED",
            str(exc),
            "Asegúrate de tener PostgreSQL 18 arriba (`docker compose up -d postgres`).",
        )


@deliveries_app.command("revoke")
def deliveries_revoke(
    ctx: typer.Context,
    delivery_id: UUID = typer.Argument(..., help="UUID del envío registrado en credential_deliveries."),
    reason: str = typer.Option("Revocación manual", "--reason", help="Motivo de revocación para auditoría."),
) -> None:
    """Elimina el enlace Bitwarden Send en Vaultwarden y marca el envío como revocado en PostgreSQL."""
    rt = _ctx(ctx)
    cmd = "infra deliveries revoke"
    audit = AuditRepository(rt.settings)
    vault = BitwardenServeClient(rt.settings)

    try:
        existing = audit.get_delivery(delivery_id)
        if not existing:
            _fail(rt, cmd, "NOT_FOUND", f"No existe ningún envío con ID '{delivery_id}'.")
            return

        if rt.dry_run:
            emit_response(
                CliResponse(
                    ok=True,
                    command=cmd,
                    dry_run=True,
                    data={"delivery_id": str(delivery_id), "bw_send_id": existing.get("bw_send_id"), "reason": reason},
                ),
                as_json=rt.as_json,
            )
            return

        bw_send_id = existing.get("bw_send_id")
        if bw_send_id:
            vault.revoke_send(str(bw_send_id))

        updated = audit.mark_revoked(delivery_id=delivery_id, actor=rt.actor, reason=reason)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider=str(existing.get("provider", "vault")),
            operation="revoke_delivery",
            target=str(delivery_id),
            result_status="ok",
            details={"reason": reason, "bw_send_id": bw_send_id},
        )
        emit_response(CliResponse(ok=True, command=cmd, data=updated), as_json=rt.as_json)
    except (VaultError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "REVOKE_FAILED", str(exc))


# ============================================================================
# GENERAL AUDIT EVENTS
# ============================================================================
@audit_app.command("list")
def audit_list(
    ctx: typer.Context,
    provider: str | None = typer.Option(None, "--provider", help="Filtra por proveedor."),
    actor: str | None = typer.Option(None, "--actor", help="Filtra por operador del equipo."),
    limit: int = typer.Option(25, "--limit", min=1, max=200),
) -> None:
    """Lista la bitácora completa de operaciones administrativas en PostgreSQL."""
    rt = _ctx(ctx)
    audit = AuditRepository(rt.settings)
    try:
        rows = audit.list_audit_events(provider=provider, actor=actor, limit=limit)
        emit_response(CliResponse(ok=True, command="infra audit list", data=rows), as_json=rt.as_json)
    except AuditDatabaseError as exc:
        _fail(rt, "infra audit list", "DB_QUERY_FAILED", str(exc))


# ============================================================================
# WASABI IAM COMMANDS
# ============================================================================
@wasabi_app.command("list-users")
def wasabi_list_users(ctx: typer.Context) -> None:
    """Lista usuarios IAM configurados en Wasabi."""
    rt = _ctx(ctx)
    client = WasabiIamClient(rt.settings)
    try:
        users = client.list_users()
        emit_response(CliResponse(ok=True, command="infra wasabi list-users", data=users), as_json=rt.as_json)
    except WasabiProviderError as exc:
        _fail(rt, "infra wasabi list-users", "WASABI_LIST_FAILED", str(exc))


@wasabi_app.command("create-user")
def wasabi_create_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", help="Nombre del usuario IAM en Wasabi."),
    to_email: str = typer.Option(..., "--to", help="Correo del destinatario que recibirá el Bitwarden Send."),
    policy_arn: str | None = typer.Option(
        None,
        "--policy-arn",
        help="ARN de política IAM a adjuntar (ej. arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess).",
    ),
    external: bool = typer.Option(True, "--external/--internal"),
    ttl: str = typer.Option("48h", "--ttl"),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin"),
) -> None:
    """Crea usuario IAM + AccessKey en Wasabi, guarda en Vaultwarden y envía vía Bitwarden Send."""
    rt = _ctx(ctx)
    cmd = "infra wasabi create-user"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={
                    "provider": "wasabi",
                    "action": "create",
                    "resource_name": username,
                    "policy_arn": policy_arn,
                    "to": to_email,
                    "recipient_kind": recipient_kind,
                    "ttl_hours": ttl_hours,
                    "pin_protected": pin,
                    "actor": rt.actor,
                },
            ),
            as_json=rt.as_json,
        )
        return

    wasabi = WasabiIamClient(rt.settings)
    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        created = wasabi.create_user_with_key(username=username, policy_arn=policy_arn)
        send_body = SecretStr(
            f"Acceso Wasabi S3 / IAM\n"
            f"Endpoint S3: https://s3.{rt.settings.wasabi_region}.wasabisys.com\n"
            f"Usuario IAM: {created.username}\n"
            f"Access Key ID: {created.access_key_id}\n"
            f"Secret Access Key: {created.secret_access_key.get_secret_value()}\n"
            + (f"Policy ARN: {created.policy_arn}\n" if created.policy_arn else "")
        )
        receipt = orch.store_and_deliver(
            provider="wasabi",
            service_label="Wasabi IAM",
            action="create",
            resource_name=created.username,
            username_label=created.access_key_id,
            secret_value=created.secret_access_key,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            collection_id=rt.settings.bw_collection_wasabi_id,
            uri=rt.settings.wasabi_iam_endpoint,
            extra_metadata={"arn": created.arn, "policy_arn": created.policy_arn},
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (WasabiProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "WASABI_CREATE_FAILED", str(exc))


@wasabi_app.command("rotate-key")
def wasabi_rotate_key(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", help="Usuario IAM existente en Wasabi."),
    to_email: str = typer.Option(..., "--to", help="Correo del destinatario."),
    external: bool = typer.Option(True, "--external/--internal"),
    ttl: str = typer.Option("48h", "--ttl"),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin"),
) -> None:
    """Genera una nueva AccessKey en Wasabi y la entrega vía Bitwarden Send."""
    rt = _ctx(ctx)
    cmd = "infra wasabi rotate-key"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={"provider": "wasabi", "action": "rotate", "resource_name": username, "to": to_email},
            ),
            as_json=rt.as_json,
        )
        return

    wasabi = WasabiIamClient(rt.settings)
    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        key = wasabi.create_access_key(username)
        send_body = SecretStr(
            f"Nueva llave Wasabi IAM (Rotación)\n"
            f"Usuario IAM: {key.username}\n"
            f"Access Key ID: {key.access_key_id}\n"
            f"Secret Access Key: {key.secret_access_key.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="wasabi",
            service_label="Wasabi IAM",
            action="rotate",
            resource_name=key.username,
            username_label=key.access_key_id,
            secret_value=key.secret_access_key,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            collection_id=rt.settings.bw_collection_wasabi_id,
            uri=rt.settings.wasabi_iam_endpoint,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (WasabiProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "WASABI_ROTATE_FAILED", str(exc))


@wasabi_app.command("delete-user")
def wasabi_delete_user(
    ctx: typer.Context,
    username: str = typer.Option(..., "--username", help="Usuario IAM a eliminar de Wasabi."),
) -> None:
    """Elimina un usuario IAM de Wasabi junto con sus llaves y políticas adjuntas."""
    rt = _ctx(ctx)
    cmd = "infra wasabi delete-user"
    if rt.dry_run:
        emit_response(
            CliResponse(ok=True, command=cmd, dry_run=True, data={"username": username, "action": "delete"}),
            as_json=rt.as_json,
        )
        return

    wasabi = WasabiIamClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        wasabi.delete_user(username)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider="wasabi",
            operation="delete_user",
            target=username,
            result_status="ok",
        )
        emit_response(CliResponse(ok=True, command=cmd, data={"username": username, "deleted": True}), as_json=rt.as_json)
    except (WasabiProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "WASABI_DELETE_FAILED", str(exc))


# ============================================================================
# GCP IAM COMMANDS
# ============================================================================
@gcp_app.command("list-sas")
def gcp_list_sas(
    ctx: typer.Context,
    project: str | None = typer.Option(None, "--project", help="ID del proyecto GCP (por defecto GCP_PROJECT_ID)."),
) -> None:
    """Lista las Service Accounts de un proyecto GCP."""
    rt = _ctx(ctx)
    client = GcpIamAdminClient(rt.settings)
    try:
        sas = client.list_service_accounts(project_id=project)
        emit_response(CliResponse(ok=True, command="infra gcp list-sas", data=sas), as_json=rt.as_json)
    except GcpProviderError as exc:
        _fail(rt, "infra gcp list-sas", "GCP_LIST_FAILED", str(exc))


@gcp_app.command("list-roles")
def gcp_list_roles(
    ctx: typer.Context,
    project: str | None = typer.Option(None, "--project", help="ID del proyecto GCP."),
) -> None:
    """Lista los bindings de roles IAM de un proyecto GCP."""
    rt = _ctx(ctx)
    client = GcpIamAdminClient(rt.settings)
    try:
        bindings = client.list_project_bindings(project_id=project)
        emit_response(CliResponse(ok=True, command="infra gcp list-roles", data=bindings), as_json=rt.as_json)
    except GcpProviderError as exc:
        _fail(rt, "infra gcp list-roles", "GCP_ROLES_FAILED", str(exc))


@gcp_app.command("grant-role")
def gcp_grant_role(
    ctx: typer.Context,
    member: str = typer.Option(..., "--member", help="Miembro IAM (ej. user:dev@empresa.com o serviceAccount:sa@proj.iam.gserviceaccount.com)."),
    role: str = typer.Option(..., "--role", help="Rol IAM (ej. roles/storage.objectViewer)."),
    project: str | None = typer.Option(None, "--project", help="ID del proyecto GCP."),
) -> None:
    """Asigna un rol IAM a un usuario o Service Account en un proyecto GCP."""
    rt = _ctx(ctx)
    cmd = "infra gcp grant-role"
    if rt.dry_run:
        emit_response(
            CliResponse(ok=True, command=cmd, dry_run=True, data={"project": project or rt.settings.gcp_project_id, "member": member, "role": role}),
            as_json=rt.as_json,
        )
        return

    client = GcpIamAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        res = client.grant_project_role(member=member, role=role, project_id=project)
        audit.record_audit_event(
            actor=rt.actor,
            via_agent=rt.via_agent,
            provider="gcp",
            operation="grant_role",
            target=member,
            result_status="ok",
            details=res,
        )
        emit_response(CliResponse(ok=True, command=cmd, data=res), as_json=rt.as_json)
    except (GcpProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "GCP_GRANT_FAILED", str(exc))


@gcp_app.command("create-sa")
def gcp_create_sa(
    ctx: typer.Context,
    account_id: str = typer.Option(..., "--account-id", help="ID de la Service Account (6-30 chars, minúsculas/guiones)."),
    to_email: str = typer.Option(..., "--to", help="Correo del destinatario que recibirá la llave JSON."),
    project: str | None = typer.Option(None, "--project", help="ID del proyecto GCP (por defecto GCP_PROJECT_ID)."),
    display_name: str | None = typer.Option(None, "--display-name", help="Nombre visible opcional."),
    role: str | None = typer.Option(None, "--role", help="Rol IAM opcional a asignar (ej. roles/viewer)."),
    external: bool = typer.Option(True, "--external/--internal"),
    ttl: str = typer.Option("48h", "--ttl"),
    max_views: int = typer.Option(2, "--max-views", min=1, max=10),
    pin: bool = typer.Option(False, "--pin"),
) -> None:
    """Crea una Service Account en GCP + llave JSON, guarda en Vaultwarden y envía vía Bitwarden Send."""
    rt = _ctx(ctx)
    cmd = "infra gcp create-sa"
    try:
        ttl_hours = parse_ttl_hours(ttl)
    except ValueError as exc:
        _fail(rt, cmd, "INVALID_TTL", str(exc))
        return

    recipient_kind: Literal["external", "internal"] = "external" if external else "internal"
    if rt.dry_run:
        emit_response(
            CliResponse(
                ok=True,
                command=cmd,
                dry_run=True,
                data={
                    "provider": "gcp",
                    "action": "create",
                    "resource_name": account_id,
                    "project": project or rt.settings.gcp_project_id,
                    "role": role,
                    "to": to_email,
                    "recipient_kind": recipient_kind,
                    "ttl_hours": ttl_hours,
                },
            ),
            as_json=rt.as_json,
        )
        return

    gcp = GcpIamAdminClient(rt.settings)
    vault = BitwardenServeClient(rt.settings)
    mailer = get_mail_notifier(rt.settings)
    audit = AuditRepository(rt.settings)
    orch = DeliveryOrchestrator(settings=rt.settings, vault=vault, mailer=mailer, audit=audit)

    try:
        created = gcp.create_service_account_with_key(
            account_id=account_id,
            display_name=display_name,
            role=role,
            project_id=project,
        )
        send_body = SecretStr(
            f"GCP Service Account JSON Key\n"
            f"Proyecto: {created.project_id}\n"
            f"Service Account: {created.email}\n"
            + (f"Rol IAM: {created.role}\n" if created.role else "")
            + f"\n{created.key_json.get_secret_value()}\n"
        )
        receipt = orch.store_and_deliver(
            provider="gcp",
            service_label="GCP IAM",
            action="create",
            resource_name=created.email,
            username_label=created.email,
            secret_value=created.key_json,
            formatted_send_body=send_body,
            recipient_email=to_email,
            recipient_kind=recipient_kind,
            ttl_hours=ttl_hours,
            max_views=max_views,
            use_pin=pin,
            actor=rt.actor,
            via_agent=rt.via_agent,
            collection_id=rt.settings.bw_collection_gcp_id,
            uri=f"https://console.cloud.google.com/iam-admin/serviceaccounts?project={created.project_id}",
            extra_metadata={"project_id": created.project_id, "key_id": created.key_id, "role": created.role},
        )
        emit_response(CliResponse(ok=True, command=cmd, data=receipt), as_json=rt.as_json)
    except (GcpProviderError, VaultError, MailDeliveryError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "GCP_CREATE_SA_FAILED", str(exc))


@gcp_app.command("disable-sa")
def gcp_disable_sa(
    ctx: typer.Context,
    email: str = typer.Option(..., "--email", help="Email completo de la Service Account."),
    project: str | None = typer.Option(None, "--project", help="ID del proyecto GCP."),
) -> None:
    """Deshabilita una Service Account en GCP."""
    rt = _ctx(ctx)
    cmd = "infra gcp disable-sa"
    if rt.dry_run:
        emit_response(CliResponse(ok=True, command=cmd, dry_run=True, data={"email": email, "enabled": False}), as_json=rt.as_json)
        return

    gcp = GcpIamAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        res = gcp.set_service_account_enabled(email=email, enabled=False, project_id=project)
        audit.record_audit_event(actor=rt.actor, via_agent=rt.via_agent, provider="gcp", operation="disable_sa", target=email, result_status="ok")
        emit_response(CliResponse(ok=True, command=cmd, data=res), as_json=rt.as_json)
    except (GcpProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "GCP_DISABLE_SA_FAILED", str(exc))


@gcp_app.command("enable-sa")
def gcp_enable_sa(
    ctx: typer.Context,
    email: str = typer.Option(..., "--email", help="Email completo de la Service Account."),
    project: str | None = typer.Option(None, "--project", help="ID del proyecto GCP."),
) -> None:
    """Habilita una Service Account en GCP."""
    rt = _ctx(ctx)
    cmd = "infra gcp enable-sa"
    if rt.dry_run:
        emit_response(CliResponse(ok=True, command=cmd, dry_run=True, data={"email": email, "enabled": True}), as_json=rt.as_json)
        return

    gcp = GcpIamAdminClient(rt.settings)
    audit = AuditRepository(rt.settings)
    try:
        res = gcp.set_service_account_enabled(email=email, enabled=True, project_id=project)
        audit.record_audit_event(actor=rt.actor, via_agent=rt.via_agent, provider="gcp", operation="enable_sa", target=email, result_status="ok")
        emit_response(CliResponse(ok=True, command=cmd, data=res), as_json=rt.as_json)
    except (GcpProviderError, AuditDatabaseError) as exc:
        _fail(rt, cmd, "GCP_ENABLE_SA_FAILED", str(exc))


if __name__ == "__main__":
    app()
