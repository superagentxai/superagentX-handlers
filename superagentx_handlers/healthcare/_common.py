"""Shared helpers for the healthcare handlers: endpoint checks, HTTP calls and PHI masking."""
import ipaddress
import json as _json
import logging
from typing import Any
from urllib.parse import urlparse

import aiohttp

logger = logging.getLogger(__name__)

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
MAX_TEXT = 500


def error(status: int, message: str) -> dict:
    return {"error": {"status": status, "message": str(message)[:MAX_TEXT]}}


def check_base_url(url: str | None, name: str) -> tuple[str | None, dict | None]:
    """An https URL (http only for localhost), without credentials, query or fragment. Returns (clean url, error)."""
    if not url:
        return None, error(400, f"{name} is not configured.")
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("https", "http") or not host:
        return None, error(400, f"{name} must be an https URL.")
    if parsed.scheme == "http" and host not in LOCAL_HOSTS:
        return None, error(400, f"{name} must use https (http is allowed for localhost only).")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None, error(400, f"{name} must not contain credentials, a query or a fragment.")
    return url.strip().rstrip("/"), None


def is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def same_origin(url: str, base: str) -> bool:
    a, b = urlparse(url), urlparse(base)
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)


async def http_json(method: str, url: str, *, headers: dict, service: str, params: dict | None = None,
                    json: Any = None, data: Any = None, timeout: int = 30) -> tuple[Any, dict | None]:
    """One HTTP call. Returns (parsed JSON or text, None) or (None, error dict). Bodies are never logged."""
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            async with session.request(method, url, headers=headers, params=params, json=json, data=data,
                                       allow_redirects=False) as response:
                text = await response.text()
                try:
                    body = _json.loads(text) if text else {}
                except ValueError:
                    body = text
                if response.status >= 400:
                    message = _message(body) or response.reason or f"{service} request failed"
                    logger.error("%s %s failed: %s", service, method, response.status)
                    return None, error(response.status, message)
                if 300 <= response.status < 400:
                    return None, error(502, f"{service} answered with a redirect, which is not followed.")
                return body, None
    except Exception as ex:  # network, TLS, timeout
        logger.error("%s %s failed: %s", service, method, type(ex).__name__)
        return None, error(503, f"Could not reach {service}: {type(ex).__name__}")


def _message(body: Any) -> str | None:
    if isinstance(body, dict):
        if body.get("resourceType") == "OperationOutcome":  # FHIR
            issues = body.get("issue") or []
            return "; ".join(str(i.get("diagnostics") or i.get("code") or "") for i in issues if isinstance(i, dict))
        return str(body.get("error_description") or body.get("message") or body.get("error") or "") or None
    if isinstance(body, str):
        return body[:200] or None
    return None


def from_json(value: Any, name: str) -> Any:
    """The workflow IDE stores JSON fields as text: parses it, "" is unset. Other values are returned as they are."""
    if not isinstance(value, str):
        return value
    if not value.strip():
        return None
    try:
        return _json.loads(value)
    except ValueError:
        raise ValueError(f"{name} is not valid JSON.") from None  # never repeats the value


def json_object(value: Any, name: str) -> dict | None:
    """A dict setting, given as a dict or as JSON text."""
    value = from_json(value, name)
    if value is not None and not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object.")
    return value


def mask(value: Any, keep: int = 4) -> str | None:
    """Keeps the last `keep` characters: '***6789'."""
    if value is None or value == "":
        return None
    s = str(value)
    return "***" + s[-keep:] if len(s) > keep else "***"


def clamp(value: Any, default: int, low: int, high: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        v = default
    return max(low, min(v, high))
