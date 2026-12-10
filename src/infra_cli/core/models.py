from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()
err_console = Console(stderr=True)


class DeliveryReceipt(BaseModel):
    """Recibo seguro apto para agentes IA (jamás contiene secretos ni URLs con fragmento)."""

    delivery_id: UUID
    status: Literal["sent", "failed", "revoked", "dry_run"]
    provider: Literal["resend", "sftpgo", "stalwart", "wasabi", "gcp", "vault", "fly", "custom"]
    action: Literal["create", "rotate", "share", "revoke"]
    resource_name: str
    recipient_email: str
    recipient_kind: Literal["external", "internal"]
    vault_item_id: str | None = None
    bw_send_id: str | None = None
    pin_protected: bool = False
    operator_pin_notice: str | None = Field(
        default=None,
        description="Aviso sobre entrega del PIN cuando aplica.",
    )
    max_views: int = 2
    expires_at: datetime | None = None
    mail_driver: str
    mail_message_id: str | None = None
    actor: str
    via_agent: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class CliResponse(BaseModel):
    ok: bool = True
    command: str
    dry_run: bool = False
    data: Any = None
    error_code: str | None = None
    message: str | None = None
    remediation: str | None = None


def emit_response(resp: CliResponse, as_json: bool) -> None:
    if as_json:
        # stdout limpio en JSON para consumo determinístico por agentes
        print(resp.model_dump_json(indent=2))
        return

    if not resp.ok:
        body = f"[bold red]{resp.message or 'Error inesperado'}[/bold red]"
        if resp.error_code:
            body += f"\nCódigo: [yellow]{resp.error_code}[/yellow]"
        if resp.remediation:
            body += f"\nSugerencia: [cyan]{resp.remediation}[/cyan]"
        err_console.print(Panel(body, title=f"Error en {resp.command}", border_style="red"))
        return

    title_prefix = "[DRY-RUN] " if resp.dry_run else ""
    if isinstance(resp.data, list):
        if not resp.data:
            console.print(f"[dim]{title_prefix}Sin registros para '{resp.command}'.[/dim]")
            return
        table = Table(title=f"{title_prefix}{resp.command}")
        first = resp.data[0]
        rows = [
            r.model_dump(mode="json") if isinstance(r, BaseModel) else dict(r)
            for r in resp.data
        ]
        cols = list(rows[0].keys())
        for col in cols:
            table.add_column(col)
        for row in rows:
            table.add_row(*[str(row.get(c, "")) for c in cols])
        console.print(table)
    elif isinstance(resp.data, BaseModel):
        dumped = resp.data.model_dump(mode="json", exclude_none=True)
        lines = [f"[bold]{k}[/bold]: {v}" for k, v in dumped.items()]
        console.print(
            Panel(
                "\n".join(lines),
                title=f"[green]{title_prefix}{resp.command}[/green]",
                border_style="green",
            )
        )
    elif isinstance(resp.data, dict):
        lines = [f"[bold]{k}[/bold]: {v}" for k, v in resp.data.items()]
        console.print(
            Panel(
                "\n".join(lines),
                title=f"[green]{title_prefix}{resp.command}[/green]",
                border_style="green",
            )
        )
    else:
        console.print(f"[green]{title_prefix}{resp.message or 'Operación completada.'}[/green]")
