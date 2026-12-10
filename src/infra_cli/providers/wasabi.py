from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from typing import Any
from urllib.parse import urlencode, urlparse
import xml.etree.ElementTree as ET

import httpx
from pydantic import SecretStr

from infra_cli.config import Settings

IAM_API_VERSION = "2010-05-08"
IAM_XML_NS = {"iam": "https://iam.amazonaws.com/doc/2010-05-08/"}


class WasabiProviderError(RuntimeError):
    """Error administrando usuarios o llaves IAM en Wasabi."""


@dataclass(frozen=True)
class CreatedWasabiUser:
    username: str
    user_id: str
    arn: str
    access_key_id: str
    secret_access_key: SecretStr
    policy_arn: str | None = None


@dataclass(frozen=True)
class CreatedWasabiKey:
    username: str
    access_key_id: str
    secret_access_key: SecretStr


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_headers(
    *,
    method: str,
    url: str,
    body: str,
    access_key: str,
    secret_key: str,
    region: str,
    service: str = "iam",
    now: datetime | None = None,
) -> dict[str, str]:
    """Genera cabeceras AWS Signature Version 4 para peticiones IAM a Wasabi."""
    dt = now or datetime.now(timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")
    parsed = urlparse(url)
    host = parsed.netloc
    canonical_uri = parsed.path or "/"
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()

    canonical_headers = (
        f"content-type:application/x-www-form-urlencoded; charset=utf-8\n"
        f"host:{host}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-date"
    canonical_request = (
        f"{method}\n{canonical_uri}\n\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    k_date = _hmac_sha256(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        "Host": host,
        "X-Amz-Date": amz_date,
        "Authorization": auth_header,
    }


def _xml_text(elem: ET.Element, tag: str) -> str:
    node = elem.find(f"iam:{tag}", IAM_XML_NS)
    if node is None:
        node = elem.find(tag)
    return (node.text or "").strip() if node is not None else ""


def _xml_findall(root: ET.Element, path: str) -> list[ET.Element]:
    ns_path = "/".join(f"iam:{part}" for part in path.split("/"))
    found = root.findall(f".//{ns_path}", IAM_XML_NS)
    if found:
        return found
    return root.findall(f".//{path}")


class WasabiIamClient:
    """Cliente administrativo para Wasabi IAM (compatible con AWS IAM Query API)."""

    def __init__(
        self,
        settings: Settings,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._endpoint = settings.wasabi_iam_endpoint.rstrip("/")
        self._region = settings.wasabi_region
        self._timeout = timeout
        self._transport = transport

    def _credentials(self) -> tuple[str, str]:
        if not self._settings.wasabi_access_key_id or not self._settings.wasabi_secret_access_key:
            raise WasabiProviderError(
                "Falta configurar WASABI_ACCESS_KEY_ID y WASABI_SECRET_ACCESS_KEY en .env."
            )
        ak = self._settings.wasabi_access_key_id.get_secret_value().strip()
        sk = self._settings.wasabi_secret_access_key.get_secret_value().strip()
        if not ak or not sk:
            raise WasabiProviderError("WASABI_ACCESS_KEY_ID o WASABI_SECRET_ACCESS_KEY están vacías.")
        return ak, sk

    def _call(self, action: str, params: dict[str, str] | None = None) -> ET.Element:
        ak, sk = self._credentials()
        form = {"Action": action, "Version": IAM_API_VERSION}
        if params:
            form.update(params)
        body = urlencode(sorted(form.items()))
        url = f"{self._endpoint}/"
        headers = _sigv4_headers(
            method="POST",
            url=url,
            body=body,
            access_key=ak,
            secret_key=sk,
            region=self._region,
        )
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                res = client.post(url, content=body, headers=headers)
                if res.status_code >= 400:
                    raise WasabiProviderError(
                        f"Wasabi IAM ({action}) respondió HTTP {res.status_code}: {res.text[:300]}"
                    )
                return ET.fromstring(res.text)
        except (httpx.HTTPError, ET.ParseError) as exc:
            raise WasabiProviderError(f"Error en Wasabi IAM ({action}): {exc}") from exc

    def list_users(self) -> list[dict[str, Any]]:
        root = self._call("ListUsers")
        users: list[dict[str, Any]] = []
        for member in _xml_findall(root, "Users/member"):
            users.append(
                {
                    "username": _xml_text(member, "UserName"),
                    "user_id": _xml_text(member, "UserId"),
                    "arn": _xml_text(member, "Arn"),
                    "create_date": _xml_text(member, "CreateDate"),
                }
            )
        return users

    def create_access_key(self, username: str) -> CreatedWasabiKey:
        root = self._call("CreateAccessKey", {"UserName": username})
        ak_nodes = _xml_findall(root, "CreateAccessKeyResult/AccessKey")
        target = ak_nodes[0] if ak_nodes else root
        access_key_id = _xml_text(target, "AccessKeyId")
        secret_key = _xml_text(target, "SecretAccessKey")
        if not access_key_id or not secret_key:
            raise WasabiProviderError("Wasabi IAM no devolvió AccessKeyId o SecretAccessKey.")
        return CreatedWasabiKey(
            username=username,
            access_key_id=access_key_id,
            secret_access_key=SecretStr(secret_key),
        )

    def create_user_with_key(
        self,
        *,
        username: str,
        policy_arn: str | None = None,
    ) -> CreatedWasabiUser:
        root = self._call("CreateUser", {"UserName": username})
        user_nodes = _xml_findall(root, "CreateUserResult/User")
        target = user_nodes[0] if user_nodes else root
        user_id = _xml_text(target, "UserId")
        arn = _xml_text(target, "Arn")

        if policy_arn:
            self._call(
                "AttachUserPolicy",
                {"UserName": username, "PolicyArn": policy_arn},
            )

        key = self.create_access_key(username)
        return CreatedWasabiUser(
            username=username,
            user_id=user_id,
            arn=arn,
            access_key_id=key.access_key_id,
            secret_access_key=key.secret_access_key,
            policy_arn=policy_arn,
        )

    def delete_user(self, username: str) -> None:
        policies_root = self._call("ListAttachedUserPolicies", {"UserName": username})
        for member in _xml_findall(policies_root, "AttachedPolicies/member"):
            p_arn = _xml_text(member, "PolicyArn")
            if p_arn:
                self._call("DetachUserPolicy", {"UserName": username, "PolicyArn": p_arn})

        keys_root = self._call("ListAccessKeys", {"UserName": username})
        for member in _xml_findall(keys_root, "AccessKeyMetadata/member"):
            ak_id = _xml_text(member, "AccessKeyId")
            if ak_id:
                self._call("DeleteAccessKey", {"UserName": username, "AccessKeyId": ak_id})

        self._call("DeleteUser", {"UserName": username})
