from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import httpx
from pydantic import SecretStr
import pytest
from typer.testing import CliRunner

from infra_cli.config import Settings
from infra_cli.core.orchestrator import DeliveryOrchestrator
from infra_cli.main import app
from infra_cli.notifiers.base import MailPayload
from infra_cli.providers.stalwart import StalwartAdminClient, StalwartProviderError
from infra_cli.vault.bw_client import BitwardenServeClient

runner = CliRunner()


class _InMemoryAuditRepo:
    def __init__(self) -> None:
        self.deliveries: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []

    def record_delivery(self, **kwargs: Any) -> None:
        self.deliveries.append(kwargs)

    def record_audit_event(self, **kwargs: Any) -> int:
        self.events.append(kwargs)
        return len(self.events)


class _CaptureMailer:
    driver_name = "outlook_smtp"

    def __init__(self) -> None:
        self.sent: list[MailPayload] = []

    def send(self, payload: MailPayload) -> str:
        self.sent.append(payload)
        return "msg-stalwart-001"


def _stalwart_settings() -> Settings:
    return Settings(
        STALWART_BASE_URL="https://mail.ejemplo.com",
        STALWART_API_TOKEN="tok_stalwart_test_123",
    )


def test_stalwart_requires_credentials() -> None:
    settings = Settings(
        STALWART_BASE_URL="https://mail.ejemplo.com",
        STALWART_API_TOKEN=None,
        STALWART_ADMIN_USER=None,
        STALWART_ADMIN_PASSWORD=None,
    )
    client = StalwartAdminClient(settings)
    with pytest.raises(StalwartProviderError, match="STALWART_API_TOKEN"):
        client.list_users()


def test_stalwart_supports_basic_auth() -> None:
    captured_auth: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_auth.append(request.headers.get("Authorization"))
        body = json.loads(request.content.decode())
        responses = []
        for method, _args, cid in body["methodCalls"]:
            if method.endswith("/query"):
                responses.append([method, {"ids": []}, cid])
            else:
                responses.append([method, {"list": []}, cid])
        return httpx.Response(200, json={"methodResponses": responses})

    settings = Settings(
        STALWART_BASE_URL="https://mail.ejemplo.com",
        STALWART_API_TOKEN=None,
        STALWART_ADMIN_USER="admin",
        STALWART_ADMIN_PASSWORD="AdminPassword123",
    )
    client = StalwartAdminClient(settings, transport=httpx.MockTransport(handler))
    assert client.list_users() == []
    assert captured_auth[0] is not None
    assert captured_auth[0].startswith("Basic ")


def test_stalwart_jmap_list_create_rotate_status() -> None:
    captured_calls: list[tuple[list[list[Any]], str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/jmap/"
        body = json.loads(request.content.decode())
        assert "urn:stalwart:jmap" in body["using"]
        captured_calls.append((body["methodCalls"], request.headers.get("Authorization")))

        responses: list[list[Any]] = []
        for method, args, cid in body["methodCalls"]:
            if method == "x:Domain/query":
                responses.append([method, {"ids": ["dom-1"]}, cid])
            elif method == "x:Domain/get":
                responses.append([method, {"list": [{"id": "dom-1", "name": "ejemplo.com"}]}, cid])
            elif method == "x:Account/query":
                responses.append([method, {"ids": ["acc-1", "acc-2", "acc-3"]}, cid])
            elif method == "x:Account/get":
                responses.append(
                    [
                        method,
                        {
                            "list": [
                                {
                                    "id": "acc-1",
                                    "@type": "User",
                                    "name": "alice",
                                    "domainId": "dom-1",
                                    "quotas": {"maxDiskQuota": 1073741824},
                                    "permissions": {"@type": "Inherit"},
                                },
                                {
                                    "id": "acc-2",
                                    "@type": "User",
                                    "name": "bob",
                                    "domainId": "dom-1",
                                    "quotas": {},
                                    "permissions": {
                                        "@type": "Merge",
                                        "disabledPermissions": {"authenticate": True},
                                    },
                                },
                                {
                                    "id": "acc-3",
                                    "@type": "User",
                                    "name": "carol",
                                    "domainId": "dom-1",
                                    "quotas": {"maxDiskQuota": 536870912},
                                    "permissions": {"@type": "Inherit"},
                                },
                            ]
                        },
                        cid,
                    ]
                )
            elif method == "x:Account/set":
                if "create" in args:
                    responses.append([method, {"created": {"new1": {"id": "acc-3"}}}, cid])
                elif "update" in args:
                    updated_ids = {k: None for k in args["update"]}
                    responses.append([method, {"updated": updated_ids}, cid])
        return httpx.Response(200, json={"methodResponses": responses})

    client = StalwartAdminClient(_stalwart_settings(), transport=httpx.MockTransport(handler))

    users = client.list_users(limit=25)
    assert len(users) == 3
    assert users[0]["name"] == "alice"
    assert users[0]["email"] == "alice@ejemplo.com"
    assert users[0]["quota_mb"] == 1024.0
    assert users[0]["status"] == "enabled"
    assert users[1]["status"] == "disabled"
    assert captured_calls[0][1] == "Bearer tok_stalwart_test_123"

    created = client.create_user(
        username="carol",
        password=SecretStr("SecretPass32Chars000000000000001"),
        emails=["carol@ejemplo.com", "c@ejemplo.com"],
        quota_mb=512,
    )
    assert created["id"] == "acc-3"
    assert created["username"] == "carol"
    create_args = captured_calls[2][0][0][1]
    new_user = create_args["create"]["new1"]
    assert new_user["@type"] == "User"
    assert new_user["domainId"] == "dom-1"
    assert new_user["quotas"]["maxDiskQuota"] == 512 * 1024 * 1024
    assert new_user["aliases"] == {"0": {"name": "c", "domainId": "dom-1"}}

    rot = client.rotate_password(
        username="carol",
        new_password=SecretStr("NewSecretPass32Chars000000000002"),
    )
    assert rot == {"id": "acc-3", "username": "carol", "status": "password_rotated"}
    rotate_update = captured_calls[4][0][0][1]["update"]["acc-3"]
    assert rotate_update["credentials"]["0"]["@type"] == "Password"

    dis = client.set_user_status(username="carol", enabled=False)
    assert dis == {"id": "acc-3", "username": "carol", "status": "disabled"}
    dis_update = captured_calls[6][0][0][1]["update"]["acc-3"]
    assert dis_update["permissions"]["@type"] == "Merge"
    assert dis_update["permissions"]["disabledPermissions"]["authenticate"] is True

    ena = client.set_user_status(username="carol", enabled=True)
    assert ena == {"id": "acc-3", "username": "carol", "status": "enabled"}
    ena_update = captured_calls[8][0][0][1]["update"]["acc-3"]
    assert ena_update["permissions"]["@type"] == "Inherit"


def test_stalwart_cli_dry_run_json() -> None:
    res = runner.invoke(
        app,
        [
            "--json",
            "--dry-run",
            "--agent",
            "--actor",
            "ana",
            "stalwart",
            "create-user",
            "--username",
            "ventas",
            "--email",
            "ventas@empresa.com",
            "--alias",
            "sales@empresa.com",
            "--to",
            "usuario@empresa.com",
            "--internal",
            "--quota-mb",
            "2048",
            "--ttl",
            "24h",
            "--pin",
        ],
    )
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["data"]["provider"] == "stalwart"
    assert payload["data"]["resource_name"] == "ventas"
    assert payload["data"]["recipient_kind"] == "internal"
    assert payload["data"]["metadata"]["emails"] == ["ventas@empresa.com", "sales@empresa.com"]

    for subcmd, expected_status in [("disable-user", "disabled"), ("enable-user", "enabled")]:
        r2 = runner.invoke(app, ["--json", "--dry-run", "stalwart", subcmd, "--username", "ventas"])
        assert r2.exit_code == 0
        p2 = json.loads(r2.stdout)
        assert p2["data"]["target_status"] == expected_status

    r3 = runner.invoke(
        app,
        ["--json", "--dry-run", "stalwart", "rotate-password", "--username", "ventas", "--to", "u@empresa.com"],
    )
    assert r3.exit_code == 0
    assert json.loads(r3.stdout)["ok"] is True

    # --no-vault debe funcionar para operador humano en --dry-run
    r4 = runner.invoke(
        app,
        [
            "--json",
            "--dry-run",
            "stalwart",
            "create-user",
            "--username",
            "ventas",
            "--email",
            "ventas@empresa.com",
            "--no-vault",
        ],
    )
    assert r4.exit_code == 0
    assert json.loads(r4.stdout)["data"]["mode"] == "no_vault_console"

    # --no-vault debe estar estrictamente bloqueado si viene --agent
    r5 = runner.invoke(
        app,
        [
            "--json",
            "--agent",
            "stalwart",
            "create-user",
            "--username",
            "ventas",
            "--email",
            "ventas@empresa.com",
            "--no-vault",
        ],
    )
    assert r5.exit_code == 1
    assert json.loads(r5.stdout)["error_code"] == "FORBIDDEN_IN_AGENT_MODE"


def test_stalwart_zero_secret_orchestrator() -> None:
    settings = Settings(BW_MOCK_MODE=True, MAIL_DRIVER="none")
    vault = BitwardenServeClient(settings)
    mailer = _CaptureMailer()
    audit = _InMemoryAuditRepo()
    orch = DeliveryOrchestrator(
        settings=settings,
        vault=vault,
        mailer=mailer,
        audit=audit,  # type: ignore[arg-type]
    )

    secret = SecretStr("StalwartMailboxSecret_32Chars_01")
    receipt = orch.store_and_deliver(
        provider="stalwart",
        service_label="Stalwart Mail",
        action="create",
        resource_name="soporte",
        username_label="soporte@empresa.com",
        secret_value=secret,
        formatted_send_body=SecretStr(f"Contraseña: {secret.get_secret_value()}"),
        recipient_email="cliente@externo.com",
        recipient_kind="external",
        ttl_hours=48,
        max_views=2,
        use_pin=True,
        actor="ana",
        via_agent=True,
    )
    serialized = receipt.model_dump_json()
    assert receipt.provider == "stalwart"
    assert isinstance(receipt.delivery_id, UUID)
    assert "StalwartMailboxSecret_32Chars_01" not in serialized
    assert "/#/send/" not in serialized
    assert len(mailer.sent) == 1
    assert "StalwartMailboxSecret_32Chars_01" not in mailer.sent[0].html_body.get_secret_value()
