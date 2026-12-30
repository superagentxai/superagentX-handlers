import asyncio
import base64
import errno
import hashlib
import json
import logging
import os
import posixpath
import socket
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, unquote, urlencode, urlparse, urlunparse, parse_qsl

import httpx
from azure.core.credentials import AccessToken
from azure.core.exceptions import ClientAuthenticationError
from azure.identity.aio import ClientSecretCredential
from kiota_abstractions.native_response_handler import NativeResponseHandler
from kiota_abstractions.base_request_configuration import RequestConfiguration
from kiota_http.middleware.options import ResponseHandlerOption
from msgraph import GraphServiceClient
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)


class OneDriveAuthenticationError(PermissionError):
    """Raised when Microsoft identity/token authentication fails."""


class _LegacyAccessTokenCredential:
    """Async TokenCredential adapter for existing access/refresh-token setups.

    GraphServiceClient accepts an Azure Identity-compatible async credential.
    This adapter preserves the existing refresh-token contract without making
    Graph API calls outside the Microsoft Graph SDK.
    """

    def __init__(self, handler: "OneDriveHandler") -> None:
        self.handler = handler
        self._expires_on = int(time.time()) + 3000

    async def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
        token = self.handler.config.get("access_token")
        if not token:
            raise OneDriveAuthenticationError(
                "An access token is required for the legacy token authentication mode."
            )

        # Refresh before expiry when a refresh token is available.
        if self.handler.config.get("refresh_token") and time.time() >= self._expires_on - 120:
            await self.handler._refresh_access_token(self.handler._oauth_client)
            self._expires_on = int(time.time()) + 3000
            token = self.handler.config.get("access_token")

        return AccessToken(token, self._expires_on)

    async def close(self) -> None:
        return None


class OneDriveHandler(BaseHandler):
    """OneDrive metadata handler using Microsoft Graph DriveItem Delta API."""

    GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
    CONNECTION_TIMEOUT = 30
    MAX_RETRIES = 3
    DEFAULT_GRAPH_PAGE_SIZE = 200

    def __init__(
        self,
        access_token: str | None = None,
        drive_id: str | None = None,
        remote_directory: str | None = None,
        refresh_token: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        tenant_id: str | None = None,
        token_url: str | None = None,
        user_email: str | None = None,
        site_url: str | None = None,
        timeout: int = CONNECTION_TIMEOUT,
        query: dict[str, Any] | None = None,
        master_key: str | None = None,
        **kwargs,
    ):
        super().__init__(**kwargs)

        self._graph_client: GraphServiceClient | None = None
        self._identity_credential: ClientSecretCredential | None = None
        self._token_credential: _LegacyAccessTokenCredential | None = None
        self._oauth_client: httpx.AsyncClient | None = None

        self._master_key = (
            master_key
            or os.getenv("OAUTH_TOKEN_ENC_KEY")
            or os.getenv("CREDENTIAL_MASTER_KEY")
        )

        self.query_context: dict[str, Any] = {}
        self.query_cursor_data: dict[str, Any] | None = None
        self._pending_query: dict[str, Any] | None = query

        # Encrypted values that are echoed back in responses.
        self.original_credentials: str | None = None
        self.original_context_data: str | None = None
        self._decrypted_credentials: dict[str, Any] | None = None
        self._tokens_refreshed = False

        initial_config = {
            "access_token": access_token,
            "drive_id": drive_id,
            "remote_directory": remote_directory,
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
            "tenant_id": tenant_id,
            "token_url": token_url,
            "user_email": user_email,
            "site_url": site_url,
            "timeout": timeout,
        }

        if query is not None:
            self.query_cursor_data = (
                query.get("jobInfo") or {}
            ).get("cursorData")

        # Do not decrypt encrypted credentials in __init__. PBKDF2 is CPU-bound;
        # it is performed with asyncio.to_thread() inside scan_metadata().
        self.config = self._validate_and_build_config(initial_config)

    # ------------------------------------------------------------------
    # CONFIGURATION AND ENCRYPTED CREDENTIALS
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_and_build_config(
        config: dict[str, Any],
    ) -> dict[str, Any]:

        access_token = config.get("access_token")
        drive_id = config.get("drive_id")
        remote_directory = config.get("remote_directory")
        timeout = config.get("timeout", OneDriveHandler.CONNECTION_TIMEOUT)

        if access_token is not None and (
            not isinstance(access_token, str) or not access_token.strip()
        ):
            raise ValueError("OneDrive access_token must be a non-empty string")

        if drive_id is not None and (
            not isinstance(drive_id, str) or not drive_id.strip()
        ):
            raise ValueError("OneDrive drive_id must be a non-empty string")

        if remote_directory is not None:
            if not isinstance(remote_directory, str) or not remote_directory.strip():
                raise ValueError("remote_directory must be a non-empty string")
            remote_directory = OneDriveHandler._normalize_remote_path(remote_directory)

        try:
            timeout = int(timeout)
        except (TypeError, ValueError) as exc:
            raise ValueError("OneDrive timeout must be a valid integer") from exc

        if timeout <= 0:
            raise ValueError("OneDrive timeout must be greater than zero")

        return {
            "access_token": access_token.strip() if access_token else None,
            "drive_id": drive_id.strip() if drive_id else None,
            "remote_directory": remote_directory,
            "refresh_token": config.get("refresh_token"),
            "client_id": config.get("client_id"),
            "client_secret": config.get("client_secret"),
            "tenant_id": config.get("tenant_id"),
            "token_url": config.get("token_url"),
            "user_email": config.get("user_email"),
            "site_url": config.get("site_url"),
            "timeout": timeout,
        }

    @classmethod
    def _decrypt_credentials(
        cls,
        encrypted_data: str,
        salt: str,
        master_key: str,
    ) -> dict[str, Any]:

        if not encrypted_data:
            raise ValueError("Encrypted credentials are required")
        if not salt:
            raise ValueError("Credential encryption salt (contextData) is required")
        if not master_key:
            raise ValueError("Credential encryption master key is required")

        combined = base64.b64decode(encrypted_data, validate=True)
        salt_bytes = base64.b64decode(salt, validate=True)

        if len(salt_bytes) != 16:
            raise ValueError("Invalid credential salt length")
        if len(combined) < 12 + 16:
            raise ValueError("Invalid encrypted credential data")

        key = hashlib.pbkdf2_hmac(
            "sha256",
            master_key.encode("utf-8"),
            salt_bytes,
            600_000,
            dklen=32,
        )

        plaintext = AESGCM(key).decrypt(combined[:12], combined[12:], None)
        credentials = json.loads(plaintext.decode("utf-8"))

        if not isinstance(credentials, dict):
            raise ValueError("Decrypted credentials must be a dictionary")

        return credentials

    @staticmethod
    def _encrypt_credentials(
        credentials: dict[str, Any],
        master_key: str,
    ) -> tuple[str, str]:
        """Encrypt in the same format that _decrypt_credentials() reads."""
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = hashlib.pbkdf2_hmac(
            "sha256",
            master_key.encode("utf-8"),
            salt,
            600_000,
            dklen=32,
        )
        ciphertext = AESGCM(key).encrypt(
            nonce,
            json.dumps(credentials).encode("utf-8"),
            None,
        )
        return (
            base64.b64encode(nonce + ciphertext).decode("ascii"),
            base64.b64encode(salt).decode("ascii"),
        )

    async def _reencrypt_if_tokens_refreshed(self) -> None:
        """Keep rotated tokens: re-encrypt only when a refresh happened."""
        if not self._tokens_refreshed or self._decrypted_credentials is None:
            return

        updated = dict(self._decrypted_credentials)
        for camel, snake in (
            ("accessToken", "access_token"),
            ("refreshToken", "refresh_token"),
        ):
            name = snake if snake in updated and camel not in updated else camel
            updated[name] = self.config.get(snake)

        self.original_credentials, self.original_context_data = (
            await asyncio.to_thread(
                self._encrypt_credentials,
                updated,
                self._master_key,
            )
        )
        self._decrypted_credentials = updated
        self._tokens_refreshed = False

    def _query_config_from_decrypted(
        self,
        query: dict[str, Any],
        decrypted: dict[str, Any],
    ) -> dict[str, Any]:
        """Map decrypted/query values into the handler configuration."""

        if not isinstance(query, dict):
            raise ValueError("query must be a dictionary")
        if not isinstance(decrypted, dict):
            raise ValueError("Decrypted credentials must be a dictionary")

        self.query_context = {
            key: query.get(key)
            for key in (
                "accountId", "userId", "locationId", "clientId",
                "jobId", "jobState", "controlUrl", "apiToken",
            )
            if key in query
        }

        return {
            "access_token": decrypted.get(
                "accessToken", decrypted.get("access_token", query.get("access_token"))
            ),
            "drive_id": decrypted.get(
                "driveId", decrypted.get("drive_id", query.get("drive_id"))
            ),
            "remote_directory": decrypted.get(
                "remoteDirectory",
                decrypted.get("remote_directory", query.get("remote_directory")),
            ),
            "refresh_token": decrypted.get("refreshToken", decrypted.get("refresh_token")),
            "client_id": decrypted.get("clientId", decrypted.get("client_id")),
            "client_secret": decrypted.get("clientSecret", decrypted.get("client_secret")),
            "tenant_id": decrypted.get("tenantId", decrypted.get("tenant_id")),
            "token_url": decrypted.get("tokenUrl", decrypted.get("token_url")),
            "user_email": decrypted.get(
                "userEmail", decrypted.get("user_email", query.get("user_email"))
            ),
            "site_url": decrypted.get(
                "siteUrl", decrypted.get("site_url", query.get("site_url"))
            ),
            "timeout": decrypted.get("timeout", self.CONNECTION_TIMEOUT),
        }

    async def _apply_query_credentials(
        self,
        query: dict[str, Any],
    ) -> None:
        """Apply query credentials without blocking the asyncio event loop."""

        if not isinstance(query, dict):
            raise ValueError("query must be a dictionary")

        encrypted = query.get("credentials")
        context_data = query.get("contextData")

        # Echo back only values that are really encrypted, never plaintext.
        is_encrypted = bool(encrypted and context_data)
        self.original_credentials = encrypted if is_encrypted else None
        self.original_context_data = context_data if is_encrypted else None
        self._decrypted_credentials = None
        self._tokens_refreshed = False

        if is_encrypted:
            decrypted = await asyncio.to_thread(
                self._decrypt_credentials,
                encrypted,
                context_data,
                self._master_key,
            )
            self._decrypted_credentials = decrypted
        else:
            decrypted = query

        query_config = self._query_config_from_decrypted(query, decrypted)
        query_config = {
            key: value for key, value in query_config.items()
            if value is not None
        }

        self.config = self._validate_and_build_config({
            **self.config,
            **query_config,
        })

    # ------------------------------------------------------------------
    # PATH AND GRAPH HELPERS
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_remote_path(remote_path: str) -> str:

        if not isinstance(remote_path, str) or not remote_path.strip():
            raise ValueError("remote_directory cannot be empty")

        normalized = posixpath.normpath("/" + remote_path.strip().lstrip("/"))

        if normalized == "/.." or normalized.startswith("/../"):
            raise ValueError("Parent directory traversal is not allowed")

        return normalized

    @staticmethod
    def _encode_path(path: str) -> str:

        return "/".join(
            quote(part, safe="")
            for part in path.strip("/").split("/")
            if part
        )

    @staticmethod
    def _timestamp_to_iso(timestamp: float | None = None) -> str:

        value = (
            timestamp
            if timestamp is not None
            else datetime.now(timezone.utc).timestamp()
        )

        return (
            datetime.fromtimestamp(value, tz=timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _parse_graph_datetime(value: str | None) -> float:

        if not value:
            return 0.0

        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except (TypeError, ValueError):
            logger.debug("Unrecognized Microsoft Graph timestamp: %s", value)
            return 0.0

    @staticmethod
    def _item_remote_path(item: dict[str, Any]) -> str:

        name = item.get("name") or ""
        parent_path = (item.get("parentReference") or {}).get("path") or ""
        marker = "root:"

        if marker in parent_path:
            parent_path = parent_path.split(marker, 1)[1]
        elif "/root" in parent_path:
            parent_path = parent_path.split("/root", 1)[1]

        # Graph percent-encodes parentReference.path (e.g. spaces as %20).
        parent_path = unquote(parent_path).rstrip("/")

        return (
            posixpath.normpath(f"{parent_path}/{name}")
            if parent_path
            else f"/{name}"
        )

    async def _ensure_parent_path(
        self,
        client: httpx.AsyncClient,
        drive_id: str,
        item: dict[str, Any],
        cache: dict[str, str | None],
    ) -> bool:
        """Fill parentReference.path, which delta responses can leave out.

        Returns False when the parent no longer exists.
        """
        if item.get("deleted") is not None or "file" not in item:
            return True

        reference = item.get("parentReference") or {}
        parent_id = reference.get("id")
        if reference.get("path") or not parent_id:
            return True

        if parent_id not in cache:
            url = (
                f"{self.GRAPH_BASE_URL}/drives/{quote(drive_id, safe='')}"
                f"/items/{quote(parent_id, safe='')}"
            )
            try:
                parent = await self._graph_get(
                    client,
                    url,
                    params={"$select": "id,name,parentReference,root"},
                )
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:
                    raise
                cache[parent_id] = None
            else:
                if "root" in parent:
                    cache[parent_id] = "root:"
                else:
                    cache[parent_id] = "root:" + quote(self._item_remote_path(parent))

        if cache[parent_id] is None:
            return False

        item["parentReference"] = {**reference, "path": cache[parent_id]}
        return True

    @staticmethod
    def _is_within_root(item_path: str, root_path: str) -> bool:

        root = posixpath.normpath(root_path)
        candidate = posixpath.normpath(item_path)

        try:
            return posixpath.commonpath((root, candidate)) == root
        except ValueError:
            return False

    # ------------------------------------------------------------------
    # AUTHENTICATION
    # ------------------------------------------------------------------

    async def _initialize_graph_client(
        self,
        oauth_client: httpx.AsyncClient,
    ) -> None:
        """Create the async Microsoft Graph SDK client for either auth mode."""

        self._oauth_client = oauth_client
        tenant_id = self.config.get("tenant_id")
        client_id = self.config.get("client_id")
        client_secret = self.config.get("client_secret")

        if all((tenant_id, client_id, client_secret)):
            # Preferred app-only flow: Azure Identity owns token acquisition,
            # caching and renewal. No manual client-credentials HTTP request.
            self._identity_credential = ClientSecretCredential(
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
            )
            credential = self._identity_credential
        elif self.config.get("access_token"):
            # Backward-compatible mode: existing access token and optional
            # refresh token are adapted to the Azure async TokenCredential API.
            self._token_credential = _LegacyAccessTokenCredential(self)
            credential = self._token_credential
        else:
            raise ValueError(
                "Provide tenant_id, client_id and client_secret, or an existing access_token."
            )

        self._graph_client = GraphServiceClient(
            credentials=credential,
            scopes=["https://graph.microsoft.com/.default"],
        )

    async def _ensure_access_token(
        self,
        client: httpx.AsyncClient,
    ) -> None:
        """Compatibility helper retained for the existing scan flow."""
        await self._initialize_graph_client(client)

    async def _resolve_drive(
        self,
        client: httpx.AsyncClient,
    ) -> str:

        user_email = self.config.get("user_email")
        site_url = self.config.get("site_url")

        if user_email:
            url = (
                f"{self.GRAPH_BASE_URL}/users/"
                f"{quote(user_email, safe='')}/drive"
            )
            payload = await self._graph_get(client, url)

        elif site_url:
            parsed = urlparse(site_url)

            if not parsed.scheme or not parsed.netloc:
                raise ValueError("site_url must be an absolute SharePoint URL")

            server_relative_path = parsed.path.rstrip("/")

            if not server_relative_path:
                raise ValueError("site_url must include the SharePoint site path")

            site_url_graph = (
                f"{self.GRAPH_BASE_URL}/sites/"
                f"{parsed.netloc}:"
                f"{quote(server_relative_path, safe='/')}"
            )

            site = await self._graph_get(client, site_url_graph)
            site_id = site.get("id")

            if not site_id:
                raise FileNotFoundError(
                    "SharePoint site could not be resolved from site_url"
                )

            payload = await self._graph_get(
                client,
                f"{self.GRAPH_BASE_URL}/sites/{quote(site_id, safe='')}/drive",
            )

        else:
            raise ValueError(
                "drive_id is optional, but provide user_email "
                "or site_url so the target drive can be resolved"
            )

        drive_id = payload.get("id")

        if not drive_id:
            raise FileNotFoundError("Microsoft Graph did not return a drive ID")

        self.config["drive_id"] = drive_id

        return drive_id

    async def _refresh_access_token(
        self,
        client: httpx.AsyncClient,
    ) -> None:

        refresh_token = self.config.get("refresh_token")
        client_id = self.config.get("client_id")
        client_secret = self.config.get("client_secret")
        tenant_id = self.config.get("tenant_id")

        token_url = self.config.get("token_url") or (
            f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
            if tenant_id
            else None
        )

        if not all((refresh_token, client_id, client_secret, token_url)):
            raise OneDriveAuthenticationError(
                "Microsoft Graph access token is invalid/expired "
                "and refresh-token configuration is missing"
            )

        response = await client.post(
            token_url,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "scope": "https://graph.microsoft.com/.default offline_access",
            },
        )

        if response.status_code >= 400:
            raise OneDriveAuthenticationError(
                "Microsoft Graph refresh-token authentication failed."
            )

        token_data = response.json()
        self.config["access_token"] = token_data["access_token"]

        if token_data.get("refresh_token"):
            self.config["refresh_token"] = token_data["refresh_token"]

        self._tokens_refreshed = True

    # ------------------------------------------------------------------
    # MICROSOFT GRAPH REQUEST
    # ------------------------------------------------------------------

    async def _graph_get(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        retry_auth: bool = True,
    ) -> dict[str, Any]:
        """Execute a GET through GraphServiceClient, returning raw JSON.

        ``with_url`` is used for both ordinary endpoints and Graph-provided
        @odata.nextLink/@odata.deltaLink URLs. The native response handler
        preserves the existing dictionary-based cursor and metadata logic.
        """

        if self._graph_client is None:
            await self._initialize_graph_client(client)

        if params:
            parts = urlparse(url)
            query = dict(parse_qsl(parts.query, keep_blank_values=True))
            query.update({key: str(value) for key, value in params.items()})
            url = urlunparse(parts._replace(query=urlencode(query, safe=",$:/")))

        headers = {
            "Accept": "application/json",
            "Prefer": f"odata.maxpagesize={self.DEFAULT_GRAPH_PAGE_SIZE}",
        }
        if "delta" in url.lower():
            headers["deltaExcludeParent"] = "true"

        for attempt in range(self.MAX_RETRIES + 1):
            native_handler = NativeResponseHandler()
            request_config = RequestConfiguration(
                options=[ResponseHandlerOption(native_handler)]
            )
            for name, value in headers.items():
                request_config.headers.add(name, value)

            try:
                response = await self._graph_client.drives.with_url(url).get(
                    request_configuration=request_config
                )
                # NativeResponseHandler returns an httpx.Response.
                if response is None and native_handler.value is not None:
                    response = native_handler.value
                if response is None:
                    raise RuntimeError("Microsoft Graph SDK returned an empty response.")

                if response.status_code == 410:
                    raise RuntimeError(
                        "DELTA_RESYNC_REQUIRED: Microsoft Graph invalidated the saved delta token. Restart initial enumeration."
                    )

                if response.status_code == 401 and retry_auth and attempt == 0:
                    if self._identity_credential is not None:
                        # Azure Identity automatically renews credentials; a
                        # second request obtains a fresh token from the SDK.
                        continue
                    await self._refresh_access_token(client)
                    if self._token_credential is not None:
                        self._token_credential._expires_on = int(time.time()) + 3000
                    continue

                if response.status_code in (429, 503, 504) and attempt < self.MAX_RETRIES:
                    retry_after = response.headers.get("Retry-After")
                    try:
                        delay = min(float(retry_after), 30.0) if retry_after else 2 ** attempt
                    except (TypeError, ValueError):
                        delay = 2 ** attempt
                    await asyncio.sleep(delay)
                    continue

                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict):
                    raise ValueError("Microsoft Graph returned an invalid JSON response")
                return payload

            except Exception as exc:
                status_code = getattr(exc, "response_status_code", None)
                if status_code == 410:
                    raise RuntimeError(
                        "DELTA_RESYNC_REQUIRED: Microsoft Graph invalidated the saved delta token. Restart initial enumeration."
                    ) from exc
                if status_code == 401 and retry_auth and attempt == 0:
                    if self._identity_credential is not None:
                        continue
                    await self._refresh_access_token(client)
                    if self._token_credential is not None:
                        self._token_credential._expires_on = int(time.time()) + 3000
                    continue
                if status_code in (429, 503, 504) and attempt < self.MAX_RETRIES:
                    await asyncio.sleep(2 ** attempt)
                    continue
                raise

        raise TimeoutError("Microsoft Graph request retry limit exceeded")

    async def _resolve_folder(
        self,
        client: httpx.AsyncClient,
        drive_id: str,
        remote_directory: str,
    ) -> dict[str, Any]:

        encoded_path = self._encode_path(remote_directory)
        url = f"{self.GRAPH_BASE_URL}/drives/{quote(drive_id, safe='')}/root"
        # "/" is the drive root itself and takes no path suffix.
        if encoded_path:
            url = f"{url}:/{encoded_path}"

        item = await self._graph_get(client, url)

        if not item.get("id"):
            raise FileNotFoundError(
                "Configured OneDrive remote_directory was not found"
            )

        if "folder" not in item:
            raise NotADirectoryError(
                "Configured OneDrive remote_directory is not a folder"
            )

        return item

    # ------------------------------------------------------------------
    # CURSOR VALIDATION
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_cursor(
        cursor: dict[str, Any] | None,
    ) -> dict[str, Any]:

        default_cursor = {
            "nextLink": None,
            "deltaLink": None,
            "pendingItems": [],
            "pendingNextLink": None,
            "pendingDeltaLink": None,
            "folderId": None,
            "driveId": None,
            "remoteDirectory": None,
            "lastCheckedAt": None,
            "lastFilePath": None,
            "hasMore": True,
        }

        if cursor is None:
            return default_cursor

        if not isinstance(cursor, dict):
            raise ValueError("cursorData must be a dictionary or null")

        pending_items = cursor.get("pendingItems", [])

        if not isinstance(pending_items, list):
            raise ValueError("cursorData.pendingItems must be a list")

        if not all(isinstance(item, dict) for item in pending_items):
            raise ValueError(
                "Every cursorData.pendingItems entry must be a dictionary"
            )

        for key in ("nextLink", "deltaLink", "pendingNextLink", "pendingDeltaLink"):
            value = cursor.get(key)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"cursorData.{key} must be a string or null")

        return {
            "nextLink": cursor.get("nextLink"),
            "deltaLink": cursor.get("deltaLink"),
            "pendingItems": pending_items,
            "pendingNextLink": cursor.get("pendingNextLink"),
            "pendingDeltaLink": cursor.get("pendingDeltaLink"),
            "folderId": cursor.get("folderId"),
            "driveId": cursor.get("driveId"),
            "remoteDirectory": cursor.get("remoteDirectory"),
            "lastCheckedAt": cursor.get("lastCheckedAt"),
            "lastFilePath": cursor.get(
                "lastFilePath",
                cursor.get("lastCheckedFilePath"),
            ),
            "hasMore": cursor.get("hasMore", True),
        }

    # ------------------------------------------------------------------
    # FILE METADATA MAPPING
    # ------------------------------------------------------------------

    def _get_file_metadata(
        self,
        item: dict[str, Any],
        root_path: str,
    ) -> dict[str, Any] | None:

        # Deleted items are not returned as normal file metadata.
        if item.get("deleted") is not None:
            return None

        # Ignore folders.
        if "file" not in item:
            return None

        remote_path = self._item_remote_path(item)

        if not self._is_within_root(remote_path, root_path):
            logger.debug(
                "Skipping OneDrive item outside configured root: %s",
                remote_path,
            )
            return None

        return {
            "filename": item.get("name"),
            "remotePath": remote_path,
            "size": int(item.get("size") or 0),
            "modifiedTime": self._parse_graph_datetime(
                item.get("lastModifiedDateTime")
            ),
        }

    # ------------------------------------------------------------------
    # RESPONSE AND ERROR MAPPING
    # ------------------------------------------------------------------

    @staticmethod
    def _get_failure_details(
        exc: Exception,
    ) -> tuple[int, str]:
        """Map OneDrive/Graph failures to the shared FTP status convention."""

        # ClientAuthenticationError: wrong tenant/client id or secret.
        if isinstance(exc, (OneDriveAuthenticationError, ClientAuthenticationError)):
            return 401, "Microsoft Graph authentication failed."

        if isinstance(exc, PermissionError):
            return 403, "Permission denied for the requested OneDrive operation."

        if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
            return 404, "The requested OneDrive folder or item was not found."

        if isinstance(
            exc,
            (asyncio.TimeoutError, socket.timeout, TimeoutError, httpx.TimeoutException),
        ):
            return 504, "Microsoft Graph connection or operation timed out."

        if isinstance(exc, OSError):
            if exc.errno in (errno.EACCES, errno.EPERM):
                return 403, "Permission denied for the requested OneDrive operation."
            if exc.errno == errno.ENOENT:
                return 404, "The requested OneDrive folder or item was not found."
            if exc.errno in (
                errno.ETIMEDOUT,
                errno.ECONNREFUSED,
                errno.EHOSTUNREACH,
                errno.ENETUNREACH,
            ):
                return 504, "Microsoft Graph connection or network operation failed."

        # Kiota APIError (raised by Microsoft Graph SDK) exposes the HTTP
        # status as response_status_code. Keep status mapping consistent with
        # the previous httpx implementation.
        status = getattr(exc, "response_status_code", None)
        if status is None and isinstance(exc, httpx.HTTPStatusError):
            status = exc.response.status_code

        if status is not None:
            if status == 401:
                return 401, "Microsoft Graph authentication failed."
            if status == 403:
                return 403, "Permission denied. Check Microsoft Graph application permissions."
            if status == 404:
                return 404, "The requested OneDrive folder or item was not found."
            if status == 410:
                return 409, "Microsoft Graph invalidated the saved delta token. Restart initial enumeration."
            if status >= 500 or status == 429:
                return 502, "Microsoft Graph service temporarily returned an error."
            return 400, f"Microsoft Graph request failed with HTTP {status}."

        if isinstance(exc, (ValueError, TypeError)):
            return 400, str(exc)

        if isinstance(exc, httpx.HTTPError):
            return 502, "Microsoft Graph network or protocol error."

        if "DELTA_RESYNC_REQUIRED" in str(exc):
            return 409, str(exc)

        return 500, "Unexpected error while processing OneDrive metadata."

    def _build_response(
        self,
        *,
        files: list[dict[str, Any]],
        cursor_data: dict[str, Any] | None,
        status: str,
        status_code: int,
        reason: str,
        total_files_scanned: int | None = None,
        remaining_files: int | None = None,
        batch_count: int | None = None,
        scan_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build the OneDrive response using the shared FTP response contract."""

        response: dict[str, Any] = {
            "provider": "ONEDRIVE",
            "agentStatus": {
                "status": status,
                "statusCode": status_code,
                "reason": reason,
            },
            "cursorData": cursor_data,
        }

        if status == "SUCCESS":
            stored = self._decrypted_credentials or {}
            response.update({
                "credentials": self.original_credentials,
                "contextData": self.original_context_data,
                "providerConfig": {
                    "remoteDirectory": self.config.get("remote_directory"),
                    "localPath": stored.get("localPath", stored.get("local_path")),
                    "driveId": self.config.get("drive_id"),
                    "userEmail": self.config.get("user_email"),
                    "siteUrl": self.config.get("site_url"),
                },
                "total_files_scanned": (
                    len(files) if total_files_scanned is None
                    else total_files_scanned
                ),
                "remaining_files": remaining_files,
                "batch_count": len(files) if batch_count is None else batch_count,
                "files": files,
            })

        elif status == "FAILED" and status_code == 403:
            response.update({
                "credentials": self.original_credentials,
                "contextData": self.original_context_data,
                "scanMetaData": scan_metadata,
            })

        # Other failures - minimal response only
        return response

    async def _close_clients(self) -> None:
        """Release the per-invocation Azure credential and Graph client."""
        if self._identity_credential is not None:
            try:
                await self._identity_credential.close()
            except Exception:
                logger.debug("Failed to close Azure Identity credential", exc_info=True)
            self._identity_credential = None
        self._graph_client = None
        self._token_credential = None
        self._oauth_client = None

    # ------------------------------------------------------------------
    # SCAN METADATA
    # ------------------------------------------------------------------

    @tool
    async def scan_metadata(
        self,
        batch_size: int = 100,
        cursor: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Process one application batch per invocation.

        Each workflow invocation receives one batch and returns cursorData.
        The caller must pass that complete cursorData into the next invocation.
        At most one Graph delta page is fetched per invocation. If that page
        contains more items than the application batch, the remainder is kept
        in pendingItems and processed before another Graph request is made.
        """

        # An empty dict means "no cursor yet", the same as null (first run).
        if cursor == {}:
            cursor = None

        active_query = query or self._pending_query
        if active_query is not None:
            job_info = (
                active_query.get("jobInfo")
                if isinstance(active_query, dict) else None
            )
            if cursor is None and isinstance(job_info, dict):
                cursor = job_info.get("cursorData") or None

            try:
                await self._apply_query_credentials(active_query)
                self._pending_query = None
            except Exception as exc:
                code, reason = self._get_failure_details(exc)
                return self._build_response(
                    files=[], cursor_data=cursor, status="FAILED",
                    status_code=code, reason=reason,
                    scan_metadata={"batch_size": batch_size, "cursor": cursor},
                )

        if cursor is None:
            cursor = self.query_cursor_data or None

        state: dict[str, Any] | None = None
        try:
            if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size <= 0:
                raise ValueError("batch_size must be a positive integer")

            if not self.config.get("remote_directory"):
                raise ValueError("remote_directory must be configured in OneDriveHandler")

            state = self._validate_cursor(cursor)
            remote_directory = self.config["remote_directory"]
            files: list[dict[str, Any]] = []
            last_file_path = state.get("lastFilePath")
            last_checked_at = state.get("lastCheckedAt")
            parent_paths: dict[str, str | None] = {}

            timeout = httpx.Timeout(self.config["timeout"])
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=True,
            ) as client:
                await self._ensure_access_token(client)

                drive_id = self.config.get("drive_id") or state.get("driveId")
                if not drive_id:
                    drive_id = await self._resolve_drive(client)
                self.config["drive_id"] = drive_id

                if state.get("driveId") and state["driveId"] != drive_id:
                    raise ValueError("cursorData belongs to a different OneDrive drive")
                if state.get("remoteDirectory") and state["remoteDirectory"] != remote_directory:
                    raise ValueError("cursorData belongs to a different remote_directory")

                folder_id = state.get("folderId")
                if not folder_id:
                    folder = await self._resolve_folder(client, drive_id, remote_directory)
                    folder_id = folder["id"]

                state.update({
                    "folderId": folder_id,
                    "driveId": drive_id,
                    "remoteDirectory": remote_directory,
                })

                delta_endpoint = (
                    f"{self.GRAPH_BASE_URL}/drives/{quote(drive_id, safe='')}"
                    f"/items/{quote(folder_id, safe='')}/delta"
                )

                # 1) Consume already-fetched page items first.
                pending_items = state["pendingItems"]
                if pending_items:
                    remaining_pending: list[dict[str, Any]] = []
                    for index, item in enumerate(pending_items):
                        metadata = None
                        if await self._ensure_parent_path(client, drive_id, item, parent_paths):
                            metadata = self._get_file_metadata(item, remote_directory)
                        if metadata is not None:
                            files.append(metadata)
                            last_file_path = metadata["remotePath"]
                            if metadata["modifiedTime"]:
                                last_checked_at = self._timestamp_to_iso(metadata["modifiedTime"])

                        if len(files) >= batch_size:
                            remaining_pending = pending_items[index + 1:]
                            break

                    state["pendingItems"] = remaining_pending
                    if not remaining_pending:
                        # The page's remaining items are now consumed. Only now
                        # promote its saved continuation/checkpoint URL.
                        if state.get("pendingNextLink"):
                            state["nextLink"] = state["pendingNextLink"]
                        elif state.get("pendingDeltaLink"):
                            state["deltaLink"] = state["pendingDeltaLink"]
                        state["pendingNextLink"] = None
                        state["pendingDeltaLink"] = None

                    # Return this batch without requesting another delta page.
                    state["lastFilePath"] = last_file_path
                    state["lastCheckedAt"] = last_checked_at or self._timestamp_to_iso()
                    state["hasMore"] = bool(remaining_pending or state.get("nextLink"))
                    success_reason = "OneDrive pending metadata batch retrieved successfully."

                else:
                    # 2) Fetch exactly one Graph page in this invocation.
                    if state.get("nextLink"):
                        request_url = state["nextLink"]
                        params = None
                    elif state.get("deltaLink"):
                        request_url = state["deltaLink"]
                        params = None
                    else:
                        request_url = delta_endpoint
                        params = {
                            "$top": min(batch_size, self.DEFAULT_GRAPH_PAGE_SIZE),
                            "$select": (
                                "id,name,size,lastModifiedDateTime,parentReference,"
                                "file,folder,deleted,webUrl,eTag,cTag"
                            ),
                        }
                        if state.get("lastCheckedAt"):
                            # Timestamp token fallback is supported for OneDrive
                            # for Business and SharePoint when no deltaLink exists.
                            params["token"] = state["lastCheckedAt"]

                    page = await self._graph_get(client, request_url, params=params)
                    page_items = page.get("value") or []
                    if not isinstance(page_items, list):
                        raise ValueError("Microsoft Graph delta response 'value' must be a list")

                    page_next_link = page.get("@odata.nextLink")
                    page_delta_link = page.get("@odata.deltaLink")

                    remaining_items: list[dict[str, Any]] = []
                    for index, item in enumerate(page_items):
                        metadata = None
                        if await self._ensure_parent_path(client, drive_id, item, parent_paths):
                            metadata = self._get_file_metadata(item, remote_directory)
                        if metadata is not None:
                            files.append(metadata)
                            last_file_path = metadata["remotePath"]
                            if metadata["modifiedTime"]:
                                last_checked_at = self._timestamp_to_iso(metadata["modifiedTime"])

                        if len(files) >= batch_size:
                            remaining_items = page_items[index + 1:]
                            break

                    if remaining_items:
                        state["pendingItems"] = remaining_items
                        state["pendingNextLink"] = page_next_link
                        state["pendingDeltaLink"] = page_delta_link
                        state["nextLink"] = None
                        state["hasMore"] = True
                    else:
                        state["pendingItems"] = []
                        state["pendingNextLink"] = None
                        state["pendingDeltaLink"] = None
                        state["nextLink"] = page_next_link
                        if not page_next_link and page_delta_link:
                            state["deltaLink"] = page_delta_link

                    state["lastFilePath"] = last_file_path
                    state["lastCheckedAt"] = last_checked_at or self._timestamp_to_iso()
                    state["hasMore"] = bool(
                        state.get("pendingItems")
                        or state.get("pendingNextLink")
                        or state.get("nextLink")
                    )
                    success_reason = "OneDrive metadata batch scanned successfully."

            await self._reencrypt_if_tokens_refreshed()
            return self._build_response(
                files=files, cursor_data=state, status="SUCCESS",
                status_code=200, reason=success_reason,
            )

        except Exception as exc:
            status_code, reason = self._get_failure_details(exc)
            logger.exception(
                "OneDrive metadata scan failed. Drive: %s, directory: %s, status: %s",
                self.config.get("drive_id"),
                self.config.get("remote_directory"),
                status_code,
            )
            # A token may have been refreshed before the failure.
            await self._reencrypt_if_tokens_refreshed()
            failed_cursor = state if state is not None else cursor
            return self._build_response(
                files=[], cursor_data=failed_cursor, status="FAILED",
                status_code=status_code, reason=reason,
                scan_metadata={"batch_size": batch_size, "cursor": failed_cursor},
            )

        finally:
            await self._close_clients()