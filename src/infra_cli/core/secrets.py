from __future__ import annotations

import re
import secrets
import string

from pydantic import SecretStr

ALPHANUMERIC_ALPHABET = string.ascii_letters + string.digits


def generate_secret(length: int = 32) -> SecretStr:
    """Genera una credencial criptográfica alfanumérica (32 caracteres por estándar)."""
    if length < 16 or length > 128:
        raise ValueError("La longitud del secreto debe estar entre 16 y 128 caracteres.")
    raw = "".join(secrets.choice(ALPHANUMERIC_ALPHABET) for _ in range(length))
    return SecretStr(raw)


def generate_pin(digits: int = 6) -> SecretStr:
    """Genera un PIN numérico corto para proteger enlaces Bitwarden Send opcionalmente."""
    if digits < 4 or digits > 12:
        raise ValueError("El PIN debe tener entre 4 y 12 dígitos.")
    raw = "".join(secrets.choice(string.digits) for _ in range(digits))
    return SecretStr(raw)


def parse_ttl_hours(ttl: str) -> int:
    """Convierte cadenas como '24h', '48h', '72h' o '2d' a horas enteras (1..168h)."""
    cleaned = ttl.strip().lower()
    match = re.fullmatch(r"(\d+)([hd]?)", cleaned)
    if not match:
        raise ValueError(f"Formato TTL inválido '{ttl}'. Usa ej. '24h', '48h', '72h' o '2d'.")
    amount = int(match.group(1))
    unit = match.group(2) or "h"
    hours = amount * 24 if unit == "d" else amount
    if hours < 1 or hours > 168:
        raise ValueError("El TTL permitido para enlaces de credenciales es entre 1h y 168h (7 días).")
    return hours
