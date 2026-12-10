from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from pydantic import SecretStr
import pytest
from typer.testing import CliRunner

from infra_cli.config import Settings
from infra_cli.core.orchestrator import DeliveryOrchestrator
from infra_cli.core.secrets import generate_pin, generate_secret, parse_ttl_hours
from infra_cli.main import app
from infra_cli.notifiers.base import MailPayload, build_external_send_email
from infra_cli.vault.bw_client import BitwardenServeClient

runner = CliRunner()


class InMemoryAuditRepo:
    def __init__(self) -> None:
        self.deliveries: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []

    def record_delivery(self, **kwargs: Any) -> None:
        self.deliveries.append(kwargs)

    def record_audit_event(self, **kwargs: Any) -> int:
        self.events.append(kwargs)
        return len(self.events)


class CaptureMailer:
    driver_name = "outlook_smtp"

    def __init__(self) -> None:
        self.sent: list[MailPayload] = []

    def send(self, payload: MailPayload) -> str:
        self.sent.append(payload)
        return "msg-outlook-001"


def test_secret_and_ttl_helpers() -> None:
    sec = generate_secret(32)
    raw = sec.get_secret_value()
    assert len(raw) == 32
    assert raw.isalnum()
    assert raw not in repr(sec)

    pin = generate_pin(6)
    assert len(pin.get_secret_value()) == 6
    assert pin.get_secret_value().isdigit()

    assert parse_ttl_hours("24h") == 24
    assert parse_ttl_hours("2d") == 48
    with pytest.raises(ValueError):
        parse_ttl_hours("500h")


def test_zero_secret_orchestrator_never_leaks_secret_or_pin() -> None:
    settings = Settings(BW_MOCK_MODE=True, MAIL_DRIVER="none")
    vault = BitwardenServeClient(settings)
    mailer = CaptureMailer()
    audit = InMemoryAuditRepo()

    orch = DeliveryOrchestrator(
        settings=settings,
        vault=vault,
        mailer=mailer,
        audit=audit,  # type: ignore[arg-type]
    )

    top_secret = SecretStr("SuperSensitiveToken_32Chars_9999")
    send_body = SecretStr(f"RESEND_API_KEY={top_secret.get_secret_value()}")

    receipt = orch.store_and_deliver(
        provider="resend",
        service_label="Resend API",
        action="create",
        resource_name="billing-prod",
        username_label="key_123",
        secret_value=top_secret,
        formatted_send_body=send_body,
        recipient_email="cliente@externo.com",
        recipient_kind="external",
        ttl_hours=48,
        max_views=2,
        use_pin=True,
        actor="david",
        via_agent=True,
    )

    serialized_receipt = receipt.model_dump_json()
    # Garantía crítica: ni el secreto ni la URL #fragment viajan en el recibo del agente
    assert "SuperSensitiveToken_32Chars_9999" not in serialized_receipt
    assert "/#/send/" not in serialized_receipt
    assert receipt.pin_protected is True
    assert isinstance(receipt.delivery_id, UUID)

    # El correo sí contiene el enlace cifrado de Bitwarden Send, pero NO el secreto en texto plano
    assert len(mailer.sent) == 1
    sent_html = mailer.sent[0].html_body.get_secret_value()
    assert "/#/send/" in sent_html
    assert "SuperSensitiveToken_32Chars_9999" not in sent_html

    # El historial auditable tampoco almacena el secreto
    stored_json = json.dumps(audit.deliveries, default=str)
    assert "SuperSensitiveToken_32Chars_9999" not in stored_json
    assert len(audit.events) == 1


def test_cli_dry_run_json_for_agents() -> None:
    result = runner.invoke(
        app,
        [
            "--json",
            "--dry-run",
            "--agent",
            "--actor",
            "carlos",
            "sftp",
            "create-user",
            "--username",
            "proveedor_logistica",
            "--to",
            "ops@logistica.com",
            "--external",
            "--quota-mb",
            "512",
            "--ttl",
            "24h",
            "--pin",
        ],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["data"]["provider"] == "sftpgo"
    assert payload["data"]["resource_name"] == "proveedor_logistica"
    assert payload["data"]["actor"] == "carlos"
    assert payload["data"]["via_agent"] is True
    assert payload["data"]["pin_protected"] is True


def test_external_email_escapes_html() -> None:
    from datetime import datetime, timezone

    mail = build_external_send_email(
        to_email="sec@acme.com",
        service_label="SFTPGo <Prod>",
        resource_name="user_<script>",
        send_url=SecretStr("https://vault.local/#/send/abc/xyz"),
        expires_at=datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc),
        max_views=2,
        pin_protected=False,
    )
    html_out = mail.html_body.get_secret_value()
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out


def test_bw_serve_autostart_spawns_when_session_present(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    import infra_cli.vault.bw_client as bw_mod

    calls: list[list[str]] = []
    status_checks = 0

    class FakeResponse:
        def __init__(self, ok: bool) -> None:
            self.is_success = ok

    class FakeClient:
        def __init__(self, **_: Any) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def get(self, path: str) -> FakeResponse:
            nonlocal status_checks
            assert path == "/status"
            status_checks += 1
            if status_checks == 1:
                raise httpx.ConnectError("not running yet")
            return FakeResponse(True)

    def fake_popen(cmd: list[str], **_: Any) -> None:
        calls.append(cmd)

    monkeypatch.setenv("BW_SESSION", "dummy-session-token")
    monkeypatch.setattr(bw_mod.shutil, "which", lambda name: "/usr/local/bin/bw" if name == "bw" else None)
    monkeypatch.setattr(bw_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(bw_mod.httpx, "Client", FakeClient)

    settings = Settings(BW_MOCK_MODE=False, BW_SERVE_URL="http://127.0.0.1:8087")
    vault = BitwardenServeClient(settings)
    vault._ensure_serve_running()

    assert calls == [["/usr/local/bin/bw", "serve", "--hostname", "127.0.0.1", "--port", "8087"]]


def test_bw_serve_autostart_skips_without_session(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    import infra_cli.vault.bw_client as bw_mod

    calls: list[list[str]] = []

    class FakeClient:
        def __init__(self, **_: Any) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def get(self, path: str) -> Any:
            raise httpx.ConnectError("not running")

    monkeypatch.delenv("BW_SESSION", raising=False)
    monkeypatch.setattr(bw_mod.subprocess, "Popen", lambda cmd, **_: calls.append(cmd))
    monkeypatch.setattr(bw_mod.httpx, "Client", FakeClient)

    settings = Settings(BW_MOCK_MODE=False, BW_SERVE_URL="http://127.0.0.1:8087")
    vault = BitwardenServeClient(settings)
    vault._ensure_serve_running()

    assert calls == []


def test_cli_send_text_mock_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    from infra_cli.config import get_settings

    monkeypatch.setenv("BW_MOCK_MODE", "true")
    monkeypatch.setenv("MAIL_DRIVER", "none")
    get_settings.cache_clear()
    try:
        result = runner.invoke(
            app,
            [
                "--json",
                "send",
                "text",
                "--title",
                "Acceso temporal usuario",
                "--text",
                "Usuario: juan\nClave: TempPass123",
                "--ttl",
                "24h",
                "--max-views",
                "1",
            ],
        )
        assert result.exit_code == 0, result.stdout
        payload = json.loads(result.stdout)
        assert payload["ok"] is True
        assert payload["command"] == "infra send text"
        assert payload["data"]["access_url"].startswith("http")
        assert "/#/send/" in payload["data"]["access_url"]
        assert payload["data"]["max_views"] == 1
        assert payload["data"]["mock_mode"] is True
    finally:
        get_settings.cache_clear()


def test_cli_vault_save_mock_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    from infra_cli.config import get_settings

    monkeypatch.setenv("BW_MOCK_MODE", "true")
    get_settings.cache_clear()
    try:
        result = runner.invoke(
            app,
            [
                "--json",
                "vault",
                "save",
                "--name",
                "Portal Cliente X",
                "--username",
                "admin_x",
                "--password",
                "SecretPassword123!",
                "--uri",
                "https://portal.ejemplo.com",
                "--folder",
                "Clientes/Acme",
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "SecretPassword123!" not in result.stdout
        payload = json.loads(result.stdout)
        assert payload["ok"] is True
        assert payload["command"] == "infra vault save"
        assert payload["data"]["item_id"].startswith("mock-item-")
        assert payload["data"]["name"] == "Portal Cliente X"
        assert payload["data"]["username"] == "admin_x"
        assert payload["data"]["folder"] == "Clientes/Acme"
        assert payload["data"]["folder_id"].startswith("mock-folder-")
        assert payload["data"]["mock_mode"] is True
    finally:
        get_settings.cache_clear()
