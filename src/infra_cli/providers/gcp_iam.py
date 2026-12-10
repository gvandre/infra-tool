from __future__ import annotations

import base64
from dataclasses import dataclass
import shutil
import subprocess
from typing import Any

import httpx
from pydantic import SecretStr

from infra_cli.config import Settings

IAM_BASE_URL = "https://iam.googleapis.com/v1"
CRM_BASE_URL = "https://cloudresourcemanager.googleapis.com/v1"


class GcpProviderError(RuntimeError):
    """Error administrando Service Accounts o IAM en Google Cloud Platform."""


@dataclass(frozen=True)
class CreatedGcpServiceAccount:
    project_id: str
    account_id: str
    email: str
    display_name: str
    key_id: str
    key_json: SecretStr
    role: str | None = None


class GcpIamAdminClient:
    """Cliente administrativo para GCP IAM y Resource Manager (REST v1)."""

    def __init__(
        self,
        settings: Settings,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._timeout = timeout
        self._transport = transport

    def _resolve_project(self, project_id: str | None) -> str:
        project = (project_id or self._settings.gcp_project_id or "").strip()
        if not project:
            raise GcpProviderError(
                "Falta especificar el proyecto GCP (--project o GCP_PROJECT_ID en .env)."
            )
        return project

    def _access_token(self) -> str:
        if self._settings.gcp_access_token:
            raw = self._settings.gcp_access_token.get_secret_value().strip()
            if raw:
                return raw

        gcloud_bin = shutil.which("gcloud")
        if gcloud_bin:
            try:
                proc = subprocess.run(
                    [gcloud_bin, "auth", "print-access-token"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                token = proc.stdout.strip()
                if token:
                    return token
            except (subprocess.SubprocessError, OSError):
                pass

        raise GcpProviderError(
            "Falta autenticación GCP: define GCP_ACCESS_TOKEN en .env o autentícate con `gcloud auth login`."
        )

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._access_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                res = client.request(method, url, headers=self._headers(), json=json_body)
                if res.status_code >= 400:
                    raise GcpProviderError(
                        f"GCP API respondió HTTP {res.status_code}: {res.text[:300]}"
                    )
                return res.json() if res.text.strip() else {}
        except httpx.HTTPError as exc:
            raise GcpProviderError(f"Error comunicándose con GCP API: {exc}") from exc

    def list_service_accounts(self, project_id: str | None = None) -> list[dict[str, Any]]:
        project = self._resolve_project(project_id)
        data = self._request("GET", f"{IAM_BASE_URL}/projects/{project}/serviceAccounts")
        accounts: list[dict[str, Any]] = []
        for sa in data.get("accounts", []):
            accounts.append(
                {
                    "email": sa.get("email", ""),
                    "display_name": sa.get("displayName", ""),
                    "unique_id": sa.get("uniqueId", ""),
                    "disabled": bool(sa.get("disabled", False)),
                }
            )
        return accounts

    def list_project_bindings(self, project_id: str | None = None) -> list[dict[str, Any]]:
        project = self._resolve_project(project_id)
        policy = self._request("POST", f"{CRM_BASE_URL}/projects/{project}:getIamPolicy", json_body={})
        return [
            {
                "role": b.get("role", ""),
                "members": b.get("members", []),
            }
            for b in policy.get("bindings", [])
        ]

    def grant_project_role(
        self,
        *,
        member: str,
        role: str,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        project = self._resolve_project(project_id)
        policy = self._request("POST", f"{CRM_BASE_URL}/projects/{project}:getIamPolicy", json_body={})
        bindings: list[dict[str, Any]] = list(policy.get("bindings", []))
        updated = False
        for binding in bindings:
            if binding.get("role") == role:
                members = list(binding.get("members", []))
                if member not in members:
                    members.append(member)
                binding["members"] = members
                updated = True
                break
        if not updated:
            bindings.append({"role": role, "members": [member]})

        policy["bindings"] = bindings
        self._request(
            "POST",
            f"{CRM_BASE_URL}/projects/{project}:setIamPolicy",
            json_body={"policy": policy},
        )
        return {"project_id": project, "member": member, "role": role, "status": "granted"}

    def create_service_account_with_key(
        self,
        *,
        account_id: str,
        display_name: str | None = None,
        role: str | None = None,
        project_id: str | None = None,
    ) -> CreatedGcpServiceAccount:
        project = self._resolve_project(project_id)
        label = display_name or account_id
        sa = self._request(
            "POST",
            f"{IAM_BASE_URL}/projects/{project}/serviceAccounts",
            json_body={
                "accountId": account_id,
                "serviceAccount": {"displayName": label},
            },
        )
        email = sa.get("email")
        if not email:
            raise GcpProviderError("GCP IAM no devolvió el email de la Service Account.")

        if role:
            self.grant_project_role(
                member=f"serviceAccount:{email}",
                role=role,
                project_id=project,
            )

        key_resp = self._request(
            "POST",
            f"{IAM_BASE_URL}/projects/{project}/serviceAccounts/{email}/keys",
            json_body={"privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE"},
        )
        private_b64 = key_resp.get("privateKeyData", "")
        if not private_b64:
            raise GcpProviderError("GCP IAM no devolvió privateKeyData al crear la llave.")
        decoded_json = base64.b64decode(private_b64).decode("utf-8")
        key_name = str(key_resp.get("name", ""))
        key_id = key_name.rsplit("/", 1)[-1] if key_name else "unknown"

        return CreatedGcpServiceAccount(
            project_id=project,
            account_id=account_id,
            email=str(email),
            display_name=label,
            key_id=key_id,
            key_json=SecretStr(decoded_json),
            role=role,
        )

    def set_service_account_enabled(
        self,
        *,
        email: str,
        enabled: bool,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        project = self._resolve_project(project_id)
        action = "enable" if enabled else "disable"
        self._request(
            "POST",
            f"{IAM_BASE_URL}/projects/{project}/serviceAccounts/{email}:{action}",
            json_body={},
        )
        return {"project_id": project, "email": email, "enabled": enabled}
