from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs

import httpx
from pydantic import SecretStr
from typer.testing import CliRunner

from infra_cli.config import Settings
from infra_cli.main import app
from infra_cli.providers.gcp_iam import GcpIamAdminClient
from infra_cli.providers.wasabi import WasabiIamClient

runner = CliRunner()


def test_wasabi_create_user_and_list() -> None:
    seen_actions: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
        form = parse_qs(request.content.decode("utf-8"))
        action = form["Action"][0]
        seen_actions.append(action)
        if action == "CreateUser":
            xml = """<CreateUserResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
              <CreateUserResult><User>
                <UserName>backup_bot</UserName>
                <UserId>AIDA123456</UserId>
                <Arn>arn:aws:iam::111122223333:user/backup_bot</Arn>
              </User></CreateUserResult>
            </CreateUserResponse>"""
            return httpx.Response(200, text=xml)
        if action == "AttachUserPolicy":
            assert form["PolicyArn"][0] == "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
            return httpx.Response(200, text="<AttachUserPolicyResponse/>")
        if action == "CreateAccessKey":
            xml = """<CreateAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
              <CreateAccessKeyResult><AccessKey>
                <UserName>backup_bot</UserName>
                <AccessKeyId>AKIATEST12345</AccessKeyId>
                <SecretAccessKey>WasabiSecretKeyValue9999999999</SecretAccessKey>
              </AccessKey></CreateAccessKeyResult>
            </CreateAccessKeyResponse>"""
            return httpx.Response(200, text=xml)
        if action == "ListUsers":
            xml = """<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
              <ListUsersResult><Users><member>
                <UserName>backup_bot</UserName>
                <UserId>AIDA123456</UserId>
                <Arn>arn:aws:iam::111122223333:user/backup_bot</Arn>
                <CreateDate>2026-12-10T00:00:00Z</CreateDate>
              </member></Users></ListUsersResult>
            </ListUsersResponse>"""
            return httpx.Response(200, text=xml)
        raise AssertionError(f"Unexpected action: {action}")

    settings = Settings(
        WASABI_ACCESS_KEY_ID=SecretStr("AKIAADMIN"),
        WASABI_SECRET_ACCESS_KEY=SecretStr("SECRETADMIN"),
        WASABI_IAM_ENDPOINT="https://iam.wasabisys.com",
    )
    client = WasabiIamClient(settings, transport=httpx.MockTransport(handler))
    created = client.create_user_with_key(
        username="backup_bot",
        policy_arn="arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
    )
    assert created.username == "backup_bot"
    assert created.access_key_id == "AKIATEST12345"
    assert created.secret_access_key.get_secret_value() == "WasabiSecretKeyValue9999999999"

    users = client.list_users()
    assert len(users) == 1
    assert users[0]["username"] == "backup_bot"
    assert seen_actions == ["CreateUser", "AttachUserPolicy", "CreateAccessKey", "ListUsers"]


def test_gcp_create_sa_and_grant_role() -> None:
    calls: list[tuple[str, str]] = []
    fake_key_json = json.dumps({"type": "service_account", "project_id": "mi-proj", "private_key_id": "k1"})
    b64_key = base64.b64encode(fake_key_json.encode("utf-8")).decode("utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer ya29.test-token"
        calls.append((request.method, str(request.url)))
        url = str(request.url)
        if request.method == "POST" and url.endswith("/projects/mi-proj/serviceAccounts"):
            return httpx.Response(200, json={"email": "deploy-bot@mi-proj.iam.gserviceaccount.com"})
        if request.method == "POST" and url.endswith(":getIamPolicy"):
            return httpx.Response(200, json={"etag": "abc", "bindings": []})
        if request.method == "POST" and url.endswith(":setIamPolicy"):
            body = json.loads(request.content.decode("utf-8"))
            bindings = body["policy"]["bindings"]
            assert bindings == [
                {"role": "roles/storage.objectViewer", "members": ["serviceAccount:deploy-bot@mi-proj.iam.gserviceaccount.com"]}
            ]
            return httpx.Response(200, json=body["policy"])
        if request.method == "POST" and url.endswith("/keys"):
            return httpx.Response(
                200,
                json={
                    "name": "projects/mi-proj/serviceAccounts/deploy-bot@mi-proj.iam.gserviceaccount.com/keys/k1",
                    "privateKeyData": b64_key,
                },
            )
        raise AssertionError(f"Unexpected call: {request.method} {url}")

    settings = Settings(GCP_PROJECT_ID="mi-proj", GCP_ACCESS_TOKEN=SecretStr("ya29.test-token"))
    client = GcpIamAdminClient(settings, transport=httpx.MockTransport(handler))
    created = client.create_service_account_with_key(
        account_id="deploy-bot",
        role="roles/storage.objectViewer",
    )
    assert created.email == "deploy-bot@mi-proj.iam.gserviceaccount.com"
    assert created.key_id == "k1"
    assert json.loads(created.key_json.get_secret_value())["project_id"] == "mi-proj"
    assert len(calls) == 4


def test_cli_wasabi_and_gcp_dry_run() -> None:
    res_w = runner.invoke(
        app,
        [
            "--json",
            "--dry-run",
            "wasabi",
            "create-user",
            "--username",
            "cliente_s3",
            "--to",
            "ops@cliente.com",
        ],
    )
    assert res_w.exit_code == 0, res_w.stdout
    pw = json.loads(res_w.stdout)
    assert pw["ok"] is True
    assert pw["data"]["provider"] == "wasabi"

    res_g = runner.invoke(
        app,
        [
            "--json",
            "--dry-run",
            "gcp",
            "create-sa",
            "--account-id",
            "cliente-sa",
            "--project",
            "mi-proj",
            "--role",
            "roles/viewer",
            "--to",
            "ops@cliente.com",
        ],
    )
    assert res_g.exit_code == 0, res_g.stdout
    pg = json.loads(res_g.stdout)
    assert pg["ok"] is True
    assert pg["data"]["provider"] == "gcp"
    assert pg["data"]["role"] == "roles/viewer"
