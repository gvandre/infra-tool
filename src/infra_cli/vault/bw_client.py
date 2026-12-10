from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
import shutil
import subprocess
import time
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import SecretStr

from infra_cli.config import Settings


class VaultError(RuntimeError):
    """Error comunicándose con `bw serve` / Vaultwarden."""


@dataclass(frozen=True)
class VaultSendResult:
    send_id: str
    access_url: SecretStr
    expires_at: datetime
    max_views: int
    mock_mode: bool = False


class BitwardenServeClient:
    """
    Cliente sobre el servidor local `bw serve` (127.0.0.1:8087).
    Maneja el cifrado Zero-Knowledge localmente hacia Vaultwarden sin exponer secretos al LLM.
    """

    def __init__(self, settings: Settings, timeout: float = 15.0) -> None:
        self._settings = settings
        self._base_url = settings.bw_serve_url.rstrip("/")
        self._public_url = settings.vaultwarden_public_url.rstrip("/")
        self._mock = settings.bw_mock_mode
        self._timeout = timeout

    def _ensure_serve_running(self) -> None:
        """Arranca `bw serve` en segundo plano si apunta a localhost y hay BW_SESSION."""
        try:
            with httpx.Client(base_url=self._base_url, timeout=1.0) as client:
                if client.get("/status").is_success:
                    return
        except httpx.HTTPError:
            pass

        parsed = urlparse(self._base_url)
        host = parsed.hostname or ""
        if host not in {"127.0.0.1", "localhost"}:
            return
        if not os.environ.get("BW_SESSION"):
            return
        bw_bin = shutil.which("bw")
        if not bw_bin:
            return

        port = str(parsed.port or 8087)
        subprocess.Popen(
            [bw_bin, "serve", "--hostname", host, "--port", port],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with httpx.Client(base_url=self._base_url, timeout=1.0) as client:
                    if client.get("/status").is_success:
                        return
            except httpx.HTTPError:
                pass
            time.sleep(0.25)

    def status(self) -> dict[str, Any]:
        if self._mock:
            return {
                "status": "unlocked",
                "serverUrl": self._public_url,
                "mock_mode": True,
            }
        self._ensure_serve_running()
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                res = client.get("/status")
                res.raise_for_status()
                payload = res.json()
                return payload.get("data", {}).get("template", payload)
        except httpx.HTTPError as exc:
            raise VaultError(
                f"No se pudo conectar con `bw serve` en {self._base_url}: {exc}"
            ) from exc

    def resolve_folder_id(self, folder_name: str) -> str:
        """Busca el ID de un folder (o sub-folder tipo 'Padre/Hijo') por nombre exacto."""
        if self._mock:
            return f"mock-folder-{uuid4().hex[:8]}"

        self._ensure_serve_running()
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                res = client.get("/list/object/folders")
                res.raise_for_status()
                items = res.json().get("data", {}).get("data", [])
                for folder in items:
                    if folder.get("name") == folder_name and folder.get("id"):
                        return str(folder["id"])
        except httpx.HTTPError as exc:
            raise VaultError(f"Error consultando folders en Bitwarden: {exc}") from exc

        raise VaultError(
            f"No se encontró el folder '{folder_name}' en Bitwarden. "
            "Verifica el nombre exacto (ej. 'Carpeta/Subcarpeta') o usa --folder-id."
        )

    def store_credential_item(
        self,
        *,
        name: str,
        username: str,
        secret: SecretStr,
        uri: str | None = None,
        notes: str | None = None,
        collection_id: str | None = None,
        folder_id: str | None = None,
    ) -> str:
        """Guarda o registra una credencial maestra en Vaultwarden y devuelve su item_id."""
        if self._mock:
            return f"mock-item-{uuid4().hex[:12]}"

        self._ensure_serve_running()

        item_body: dict[str, Any] = {
            "organizationId": self._settings.bw_org_id or None,
            "collectionIds": [collection_id] if collection_id else [],
            "folderId": folder_id,
            "type": 1,  # Login item
            "name": name,
            "notes": notes or "Gestionado automáticamente por infra-tools CLI.",
            "login": {
                "username": username,
                "password": secret.get_secret_value(),
                "uris": [{"match": None, "uri": uri}] if uri else [],
            },
        }
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                res = client.post("/object/item", json=item_body)
                res.raise_for_status()
                data = res.json().get("data", {})
                item_id = data.get("id")
                if not item_id:
                    raise VaultError("`bw serve` no devolvió un ID de ítem válido.")
                return str(item_id)
        except httpx.HTTPError as exc:
            raise VaultError(f"Fallo guardando credencial en Vaultwarden: {exc}") from exc

    def get_item_secret(self, item_id: str) -> tuple[str, str, SecretStr]:
        """Recupera (name, username, secret) en memoria desde un item_id existente."""
        if self._mock:
            return (f"Mock Item {item_id}", "mock_user", SecretStr("MockSecretValue32Chars0000000001"))

        self._ensure_serve_running()

        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                res = client.get(f"/object/item/{item_id}")
                res.raise_for_status()
                data = res.json().get("data", {})
                name = data.get("name", item_id)
                login = data.get("login") or {}
                username = login.get("username") or ""
                password = login.get("password")
                if not password:
                    raise VaultError(f"El ítem '{item_id}' no contiene un campo password.")
                return (name, username, SecretStr(password))
        except httpx.HTTPError as exc:
            raise VaultError(f"No se pudo leer el ítem '{item_id}' desde Vaultwarden: {exc}") from exc

    def create_text_send(
        self,
        *,
        title: str,
        formatted_secret_text: SecretStr,
        ttl_hours: int = 48,
        max_views: int = 2,
        pin: SecretStr | None = None,
    ) -> VaultSendResult:
        """Crea un Bitwarden Send tipo texto E2EE y retorna ID + URL en memoria."""
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=ttl_hours)
        # Vaultwarden borra definitivamente el Send al llegar deletionDate
        iso_exp = expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")

        if self._mock:
            fake_id = f"mock-send-{uuid4().hex[:10]}"
            fake_key = uuid4().hex[:16]
            return VaultSendResult(
                send_id=fake_id,
                access_url=SecretStr(f"{self._public_url}/#/send/{fake_id}/{fake_key}"),
                expires_at=expires_at,
                max_views=max_views,
                mock_mode=True,
            )

        self._ensure_serve_running()

        payload: dict[str, Any] = {
            "name": title,
            "notes": "Generado por infra-tools",
            "type": 0,  # 0 = Text Send
            "text": {
                "text": formatted_secret_text.get_secret_value(),
                "hidden": True,
            },
            "maxAccessCount": max_views,
            "deletionDate": iso_exp,
            "expirationDate": iso_exp,
            "password": pin.get_secret_value() if pin else None,
            "disabled": False,
            "hideEmail": True,
        }
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                res = client.post("/object/send", json=payload)
                res.raise_for_status()
                data = res.json().get("data", {})
                send_id = data.get("id")
                access_url = data.get("accessUrl")
                if not send_id or not access_url:
                    raise VaultError("`bw serve` no devolvió send_id o accessUrl.")
                # Si bw serve devuelve URL con host genérico, normalizar con VAULTWARDEN_PUBLIC_URL si aplica
                return VaultSendResult(
                    send_id=str(send_id),
                    access_url=SecretStr(str(access_url)),
                    expires_at=expires_at,
                    max_views=max_views,
                    mock_mode=False,
                )
        except httpx.HTTPError as exc:
            raise VaultError(f"Fallo creando Bitwarden Send: {exc}") from exc

    def revoke_send(self, send_id: str) -> None:
        """Elimina inmediatamente un Bitwarden Send activo."""
        if self._mock or send_id.startswith("mock-send-"):
            return
        self._ensure_serve_running()
        try:
            with httpx.Client(base_url=self._base_url, timeout=self._timeout) as client:
                res = client.delete(f"/object/send/{send_id}")
                res.raise_for_status()
        except httpx.HTTPError as exc:
            raise VaultError(f"No se pudo revocar el Bitwarden Send '{send_id}': {exc}") from exc
