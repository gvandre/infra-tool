from __future__ import annotations

from typing import Any

import httpx
from pydantic import SecretStr

from infra_cli.config import Settings


class SftpGoProviderError(RuntimeError):
    """Error administrando usuarios o recursos en SFTPGo API v2."""


class SftpGoAdminClient:
    """Cliente para SFTPGo REST API v2 (`/api/v2/token`, `/api/v2/users`)."""

    def __init__(self, settings: Settings, timeout: float = 15.0) -> None:
        self._settings = settings
        self._base_url = settings.sftpgo_base_url.rstrip("/")
        self._timeout = timeout

    def _get_jwt(self, client: httpx.Client) -> str:
        res = client.get(
            "/api/v2/token",
            auth=(
                self._settings.sftpgo_admin_user,
                self._settings.sftpgo_admin_password.get_secret_value(),
            ),
        )
        res.raise_for_status()
        token = res.json().get("access_token")
        if not token:
            raise SftpGoProviderError("SFTPGo no devolvió access_token en /api/v2/token.")
        return str(token)

    def list_users(self, limit: int = 50) -> list[dict[str, Any]]:
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                jwt = self._get_jwt(client)
                res = client.get(
                    "/api/v2/users",
                    params={"limit": max(1, min(limit, 200))},
                    headers={"Authorization": f"Bearer {jwt}"},
                )
                res.raise_for_status()
                users = res.json()
                return [
                    {
                        "id": u.get("id"),
                        "username": u.get("username"),
                        "status": "enabled" if u.get("status") == 1 else "disabled",
                        "home_dir": u.get("home_dir"),
                        "quota_mb": round((u.get("quota_size") or 0) / (1024 * 1024), 2),
                    }
                    for u in users
                ]
        except httpx.HTTPError as exc:
            raise SftpGoProviderError(f"Error listando usuarios en SFTPGo: {exc}") from exc

    def create_user(
        self,
        *,
        username: str,
        password: SecretStr,
        home_dir: str | None = None,
        quota_mb: int = 0,
        description: str | None = None,
    ) -> dict[str, Any]:
        resolved_home = home_dir or f"/var/lib/sftpgo/users/{username}"
        quota_bytes = max(0, quota_mb) * 1024 * 1024
        payload: dict[str, Any] = {
            "username": username,
            "password": password.get_secret_value(),
            "status": 1,
            "description": description or "Creado por infra-tools CLI",
            "home_dir": resolved_home,
            "quota_size": quota_bytes,
            "permissions": {
                "/": ["*"],
            },
        }
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                jwt = self._get_jwt(client)
                res = client.post(
                    "/api/v2/users",
                    json=payload,
                    headers={"Authorization": f"Bearer {jwt}"},
                )
                res.raise_for_status()
                created = res.json()
                return {
                    "id": created.get("id"),
                    "username": created.get("username", username),
                    "home_dir": created.get("home_dir", resolved_home),
                    "quota_mb": quota_mb,
                }
        except httpx.HTTPError as exc:
            raise SftpGoProviderError(f"Error creando usuario '{username}' en SFTPGo: {exc}") from exc

    def rotate_password(self, *, username: str, new_password: SecretStr) -> dict[str, Any]:
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                jwt = self._get_jwt(client)
                headers = {"Authorization": f"Bearer {jwt}"}
                current_res = client.get(f"/api/v2/users/{username}", headers=headers)
                current_res.raise_for_status()
                user_obj = dict(current_res.json())
                user_obj["password"] = new_password.get_secret_value()
                put_res = client.put(
                    f"/api/v2/users/{username}",
                    json=user_obj,
                    headers=headers,
                )
                put_res.raise_for_status()
                return {
                    "username": username,
                    "status": "password_rotated",
                }
        except httpx.HTTPError as exc:
            raise SftpGoProviderError(
                f"Error rotando contraseña de '{username}' en SFTPGo: {exc}"
            ) from exc

    def set_user_status(self, *, username: str, enabled: bool) -> dict[str, Any]:
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                jwt = self._get_jwt(client)
                headers = {"Authorization": f"Bearer {jwt}"}
                current_res = client.get(f"/api/v2/users/{username}", headers=headers)
                current_res.raise_for_status()
                user_obj = dict(current_res.json())
                user_obj["status"] = 1 if enabled else 0
                user_obj.pop("password", None)
                put_res = client.put(
                    f"/api/v2/users/{username}",
                    json=user_obj,
                    headers=headers,
                )
                put_res.raise_for_status()
                return {
                    "username": username,
                    "status": "enabled" if enabled else "disabled",
                }
        except httpx.HTTPError as exc:
            raise SftpGoProviderError(
                f"Error actualizando estado de '{username}' en SFTPGo: {exc}"
            ) from exc
