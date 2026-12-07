from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

import httpx
from pydantic import SecretStr

from infra_cli.config import Settings


class ResendProviderError(RuntimeError):
    """Error administrando recursos en la API de Resend."""


@dataclass(frozen=True)
class CreatedResendKey:
    key_id: str
    name: str
    permission: str
    domain_id: str | None
    token: SecretStr


class ResendAdminClient:
    """Cliente administrativo de Resend (API Keys y Dominios)."""

    def __init__(self, settings: Settings, timeout: float = 15.0) -> None:
        self._settings = settings
        self._base_url = settings.resend_base_url.rstrip("/")
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        if not self._settings.resend_master_api_key:
            raise ResendProviderError(
                "Falta configurar RESEND_MASTER_API_KEY en el archivo .env."
            )
        raw = self._settings.resend_master_api_key.get_secret_value().strip()
        if not raw:
            raise ResendProviderError("RESEND_MASTER_API_KEY está vacía.")
        return {
            "Authorization": f"Bearer {raw}",
            "Content-Type": "application/json",
        }

    def list_api_keys(self) -> list[dict[str, Any]]:
        try:
            with httpx.Client(
                base_url=self._base_url,
                headers=self._headers(),
                timeout=self._timeout,
            ) as client:
                res = client.get("/api-keys")
                res.raise_for_status()
                data = res.json().get("data", [])
                return [
                    {
                        "id": item.get("id"),
                        "name": item.get("name"),
                        "created_at": item.get("created_at"),
                    }
                    for item in data
                ]
        except httpx.HTTPError as exc:
            raise ResendProviderError(f"Error listando API keys en Resend: {exc}") from exc

    def create_api_key(
        self,
        *,
        name: str,
        permission: Literal["full_access", "sending_access"] = "sending_access",
        domain_id: str | None = None,
    ) -> CreatedResendKey:
        payload: dict[str, Any] = {
            "name": name,
            "permission": permission,
        }
        if domain_id:
            payload["domain_id"] = domain_id

        try:
            with httpx.Client(
                base_url=self._base_url,
                headers=self._headers(),
                timeout=self._timeout,
            ) as client:
                res = client.post("/api-keys", json=payload)
                res.raise_for_status()
                body = res.json()
                key_id = body.get("id")
                token = body.get("token")
                if not key_id or not token:
                    raise ResendProviderError("Resend no devolvió 'id' o 'token' al crear la API key.")
                return CreatedResendKey(
                    key_id=str(key_id),
                    name=name,
                    permission=permission,
                    domain_id=domain_id,
                    token=SecretStr(str(token)),
                )
        except httpx.HTTPError as exc:
            raise ResendProviderError(f"Error creando API key '{name}' en Resend: {exc}") from exc

    def revoke_api_key(self, key_id: str) -> None:
        try:
            with httpx.Client(
                base_url=self._base_url,
                headers=self._headers(),
                timeout=self._timeout,
            ) as client:
                res = client.delete(f"/api-keys/{key_id}")
                res.raise_for_status()
        except httpx.HTTPError as exc:
            raise ResendProviderError(f"Error revocando API key '{key_id}' en Resend: {exc}") from exc

    def list_domains(self) -> list[dict[str, Any]]:
        try:
            with httpx.Client(
                base_url=self._base_url,
                headers=self._headers(),
                timeout=self._timeout,
            ) as client:
                res = client.get("/domains")
                res.raise_for_status()
                data = res.json().get("data", [])
                return [
                    {
                        "id": d.get("id"),
                        "name": d.get("name"),
                        "status": d.get("status"),
                        "region": d.get("region"),
                        "created_at": d.get("created_at"),
                    }
                    for d in data
                ]
        except httpx.HTTPError as exc:
            raise ResendProviderError(f"Error listando dominios en Resend: {exc}") from exc

    def verify_domain(self, domain_id: str) -> dict[str, Any]:
        try:
            with httpx.Client(
                base_url=self._base_url,
                headers=self._headers(),
                timeout=self._timeout,
            ) as client:
                res = client.post(f"/domains/{domain_id}/verify")
                res.raise_for_status()
                return dict(res.json())
        except httpx.HTTPError as exc:
            raise ResendProviderError(f"Error iniciando verificación del dominio '{domain_id}': {exc}") from exc
