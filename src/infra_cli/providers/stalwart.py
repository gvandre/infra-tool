from __future__ import annotations

from typing import Any

import httpx
from pydantic import SecretStr

from infra_cli.config import Settings

_JMAP_USING = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"]
_DISABLED_PERMISSIONS = {
    "authenticate": True,
    "emailSend": True,
    "emailReceive": True,
}


class StalwartProviderError(RuntimeError):
    """Error administrando cuentas en Stalwart Mail Server (JMAP 0.16+)."""


class StalwartAdminClient:
    """Cliente administrativo para Stalwart 0.16+ vía JMAP (`POST /jmap/`)."""

    def __init__(
        self,
        settings: Settings,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._base_url = settings.stalwart_base_url.rstrip("/")
        self._timeout = timeout
        self._transport = transport

    def _auth_config(self) -> tuple[dict[str, str], tuple[str, str] | None]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        token = (
            self._settings.stalwart_api_token.get_secret_value().strip()
            if self._settings.stalwart_api_token
            else ""
        )
        if token:
            headers["Authorization"] = f"Bearer {token}"
            return headers, None

        admin_user = (self._settings.stalwart_admin_user or "").strip()
        admin_pass = (
            self._settings.stalwart_admin_password.get_secret_value()
            if self._settings.stalwart_admin_password
            else ""
        )
        if admin_user and admin_pass:
            return headers, (admin_user, admin_pass)

        raise StalwartProviderError(
            "Falta configurar STALWART_API_TOKEN o STALWART_ADMIN_USER/STALWART_ADMIN_PASSWORD en .env."
        )

    def _client(self) -> httpx.Client:
        headers, basic_auth = self._auth_config()
        return httpx.Client(
            base_url=self._base_url,
            headers=headers,
            auth=basic_auth,
            timeout=self._timeout,
            transport=self._transport,
        )

    def _jmap_call(self, method_calls: list[list[Any]]) -> list[list[Any]]:
        payload = {
            "using": _JMAP_USING,
            "methodCalls": method_calls,
        }
        try:
            with self._client() as client:
                res = client.post("/jmap/", json=payload)
                res.raise_for_status()
                body = res.json()
        except httpx.HTTPError as exc:
            raise StalwartProviderError(f"Error de conexión con Stalwart JMAP: {exc}") from exc

        responses = body.get("methodResponses")
        if not isinstance(responses, list):
            raise StalwartProviderError("Respuesta JMAP inválida de Stalwart (sin methodResponses).")

        for name, resp_data, _call_id in responses:
            if name == "error":
                desc = resp_data.get("description") or resp_data.get("type") or str(resp_data)
                raise StalwartProviderError(f"Error JMAP de Stalwart: {desc}")
        return responses

    @staticmethod
    def _find_response(responses: list[list[Any]], call_id: str) -> dict[str, Any]:
        for _name, resp_data, cid in responses:
            if cid == call_id and isinstance(resp_data, dict):
                return resp_data
        raise StalwartProviderError(f"No se encontró respuesta JMAP para call_id='{call_id}'.")

    def _list_domains_map(self) -> dict[str, str]:
        """Devuelve un mapa `{domain_id: domain_name}` desde `x:Domain/query` + `x:Domain/get`."""
        responses = self._jmap_call(
            [
                ["x:Domain/query", {"filter": {}}, "dq"],
                [
                    "x:Domain/get",
                    {
                        "#ids": {
                            "resultOf": "dq",
                            "name": "x:Domain/query",
                            "path": "/ids",
                        }
                    },
                    "dg",
                ],
            ]
        )
        domain_list = self._find_response(responses, "dg").get("list", [])
        return {
            str(d["id"]): str(d["name"])
            for d in domain_list
            if d.get("id") and d.get("name")
        }

    def _resolve_domain_id(self, domain_name: str, domains_by_name: dict[str, str]) -> str:
        key = domain_name.strip().lower()
        domain_id = domains_by_name.get(key)
        if not domain_id:
            raise StalwartProviderError(
                f"Dominio '{domain_name}' no encontrado en Stalwart. Créalo primero en el servidor."
            )
        return domain_id

    def _find_account_id(self, username: str) -> str:
        responses = self._jmap_call(
            [
                ["x:Account/query", {"filter": {}}, "aq"],
                [
                    "x:Account/get",
                    {
                        "#ids": {
                            "resultOf": "aq",
                            "name": "x:Account/query",
                            "path": "/ids",
                        }
                    },
                    "ag",
                ],
            ]
        )
        accounts = self._find_response(responses, "ag").get("list", [])
        for acc in accounts:
            if acc.get("name") == username:
                return str(acc["id"])
        raise StalwartProviderError(f"Cuenta '{username}' no encontrada en Stalwart.")

    def list_users(
        self,
        limit: int = 50,
        principal_type: str | None = "User",
    ) -> list[dict[str, Any]]:
        """Lista cuentas registradas en Stalwart 0.16 vía `x:Account/query` + `x:Account/get`."""
        responses = self._jmap_call(
            [
                ["x:Domain/query", {"filter": {}}, "dq"],
                [
                    "x:Domain/get",
                    {"#ids": {"resultOf": "dq", "name": "x:Domain/query", "path": "/ids"}},
                    "dg",
                ],
                ["x:Account/query", {"filter": {}, "limit": max(1, min(limit, 200))}, "aq"],
                [
                    "x:Account/get",
                    {"#ids": {"resultOf": "aq", "name": "x:Account/query", "path": "/ids"}},
                    "ag",
                ],
            ]
        )
        domains_by_id = {
            str(d["id"]): str(d["name"])
            for d in self._find_response(responses, "dg").get("list", [])
            if d.get("id") and d.get("name")
        }
        accounts = self._find_response(responses, "ag").get("list", [])
        results: list[dict[str, Any]] = []
        for acc in accounts:
            acc_type = acc.get("@type") or "User"
            if principal_type and acc_type.lower() != principal_type.lower():
                continue
            domain_name = domains_by_id.get(str(acc.get("domainId", "")), "")
            name = str(acc.get("name", ""))
            primary_email = f"{name}@{domain_name}" if domain_name and name else name
            quotas = acc.get("quotas") or {}
            max_disk = quotas.get("maxDiskQuota") or 0
            perms = acc.get("permissions") or {}
            disabled_map = perms.get("disabledPermissions") or {}
            is_disabled = bool(disabled_map.get("authenticate"))
            results.append(
                {
                    "id": acc.get("id"),
                    "name": name,
                    "type": acc_type,
                    "email": primary_email,
                    "quota_mb": round(max_disk / (1024 * 1024), 2),
                    "status": "disabled" if is_disabled else "enabled",
                }
            )
        return results

    def create_user(
        self,
        *,
        username: str,
        password: SecretStr,
        emails: list[str],
        description: str | None = None,
        quota_mb: int = 0,
    ) -> dict[str, Any]:
        """Crea una cuenta `User` en Stalwart 0.16 vía `x:Account/set`."""
        if not emails or "@" not in emails[0]:
            raise StalwartProviderError("Debes indicar un correo principal válido (usuario@dominio).")

        domains_by_id = self._list_domains_map()
        domains_by_name = {name.lower(): did for did, name in domains_by_id.items()}

        primary_local, primary_domain = emails[0].split("@", 1)
        primary_domain_id = self._resolve_domain_id(primary_domain, domains_by_name)

        alias_list: list[dict[str, str]] = []
        if primary_local != username:
            alias_list.append({"name": primary_local, "domainId": primary_domain_id})
        for alias_email in emails[1:]:
            if "@" not in alias_email:
                raise StalwartProviderError(f"Alias de correo inválido: '{alias_email}'.")
            a_local, a_domain = alias_email.split("@", 1)
            alias_list.append(
                {
                    "name": a_local,
                    "domainId": self._resolve_domain_id(a_domain, domains_by_name),
                }
            )
        aliases = {str(idx): item for idx, item in enumerate(alias_list)}

        account_obj: dict[str, Any] = {
            "@type": "User",
            "name": username,
            "domainId": primary_domain_id,
            "credentials": {
                "0": {
                    "@type": "Password",
                    "secret": password.get_secret_value(),
                }
            },
            "aliases": aliases,
            "roles": {"@type": "User"},
            "permissions": {"@type": "Inherit"},
        }
        if description:
            account_obj["description"] = description
        if quota_mb > 0:
            account_obj["quotas"] = {"maxDiskQuota": quota_mb * 1024 * 1024}

        responses = self._jmap_call(
            [["x:Account/set", {"create": {"new1": account_obj}}, "c1"]]
        )
        set_resp = self._find_response(responses, "c1")
        not_created = set_resp.get("notCreated") or {}
        if "new1" in not_created:
            err = not_created["new1"]
            detail = err.get("description") or err
            props = err.get("properties")
            if props:
                detail = f"{detail} (properties={props})"
            raise StalwartProviderError(
                f"No se pudo crear la cuenta '{username}' en Stalwart: {detail}"
            )
        created = (set_resp.get("created") or {}).get("new1") or {}
        return {
            "id": created.get("id"),
            "username": username,
            "emails": emails,
            "quota_mb": quota_mb,
        }

    def rotate_password(
        self,
        *,
        username: str,
        new_password: SecretStr,
    ) -> dict[str, Any]:
        """Rota la contraseña de una cuenta en Stalwart 0.16 vía `x:Account/set`."""
        account_id = self._find_account_id(username)
        responses = self._jmap_call(
            [
                [
                    "x:Account/set",
                    {
                        "update": {
                            account_id: {
                                "credentials": {
                                    "0": {
                                        "@type": "Password",
                                        "secret": new_password.get_secret_value(),
                                    }
                                }
                            }
                        }
                    },
                    "u1",
                ]
            ]
        )
        not_updated = self._find_response(responses, "u1").get("notUpdated") or {}
        if account_id in not_updated:
            err = not_updated[account_id]
            raise StalwartProviderError(
                f"No se pudo rotar contraseña de '{username}': {err.get('description') or err}"
            )
        return {
            "id": account_id,
            "username": username,
            "status": "password_rotated",
        }

    def set_user_status(self, *, username: str, enabled: bool) -> dict[str, Any]:
        """Habilita o deshabilita el acceso de una cuenta en Stalwart 0.16 vía `x:Account/set`."""
        account_id = self._find_account_id(username)
        permissions_patch: dict[str, Any] = (
            {"@type": "Inherit"}
            if enabled
            else {"@type": "Merge", "disabledPermissions": dict(_DISABLED_PERMISSIONS)}
        )
        responses = self._jmap_call(
            [
                [
                    "x:Account/set",
                    {"update": {account_id: {"permissions": permissions_patch}}},
                    "u1",
                ]
            ]
        )
        not_updated = self._find_response(responses, "u1").get("notUpdated") or {}
        if account_id in not_updated:
            err = not_updated[account_id]
            raise StalwartProviderError(
                f"No se pudo actualizar estado de '{username}': {err.get('description') or err}"
            )
        return {
            "id": account_id,
            "username": username,
            "status": "enabled" if enabled else "disabled",
        }
