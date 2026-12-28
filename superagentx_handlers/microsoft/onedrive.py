import asyncio
import base64
import hashlib
import json
import logging
import os
import posixpath
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)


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

        self._master_key = (
            master_key
            or os.getenv("OAUTH_TOKEN_ENC_KEY")
            or os.getenv("CREDENTIAL_MASTER_KEY")
        )

        self.query_context: dict[str, Any] = {}
        self.query_cursor_data: dict[str, Any] | None = None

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
            initial_config.update(self._credentials_from_query(query))
            self.query_cursor_data = (
                query.get("jobInfo") or {}
            ).get("cursorData")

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
        timeout = config.get(
            "timeout",
            OneDriveHandler.CONNECTION_TIMEOUT,
        )

        if access_token is not None and (
            not isinstance(access_token, str)
            or not access_token.strip()
        ):
            raise ValueError(
                "OneDrive access_token must be a non-empty string"
            )

        if drive_id is not None and (
            not isinstance(drive_id, str)
            or not drive_id.strip()
        ):
            raise ValueError(
                "OneDrive drive_id must be a non-empty string"
            )

        if remote_directory is not None:
            if (
                not isinstance(remote_directory, str)
                or not remote_directory.strip()
            ):
                raise ValueError(
                    "remote_directory must be a non-empty string"
                )

            remote_directory = (
                OneDriveHandler._normalize_remote_path(
                    remote_directory
                )
            )

        try:
            timeout = int(timeout)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "OneDrive timeout must be a valid integer"
            ) from exc

        if timeout <= 0:
            raise ValueError(
                "OneDrive timeout must be greater than zero"
            )

        return {
            "access_token": (
                access_token.strip() if access_token else None
            ),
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
            raise ValueError(
                "Encrypted credentials are required"
            )

        if not salt:
            raise ValueError(
                "Credential encryption salt (contextData) is required"
            )

        if not master_key:
            raise ValueError(
                "Credential encryption master key is required"
            )

        combined = base64.b64decode(
            encrypted_data,
            validate=True,
        )

        salt_bytes = base64.b64decode(
            salt,
            validate=True,
        )

        if len(salt_bytes) != 16:
            raise ValueError(
                "Invalid credential salt length"
            )

        if len(combined) < 12 + 16:
            raise ValueError(
                "Invalid encrypted credential data"
            )

        key = hashlib.pbkdf2_hmac(
            "sha256",
            master_key.encode("utf-8"),
            salt_bytes,
            600_000,
            dklen=32,
        )

        plaintext = AESGCM(key).decrypt(
            combined[:12],
            combined[12:],
            None,
        )

        credentials = json.loads(
            plaintext.decode("utf-8")
        )

        if not isinstance(credentials, dict):
            raise ValueError(
                "Decrypted credentials must be a dictionary"
            )

        return credentials

    def _credentials_from_query(
        self,
        query: dict[str, Any],
    ) -> dict[str, Any]:

        if not isinstance(query, dict):
            raise ValueError(
                "query must be a dictionary"
            )

        if query.get("credentials") and query.get("contextData"):
            decrypted = self._decrypt_credentials(
                encrypted_data=query.get("credentials"),
                salt=query.get("contextData"),
                master_key=self._master_key,
            )
        else:
            decrypted = query

        self.query_context = {
            key: query.get(key)
            for key in (
                "accountId",
                "userId",
                "locationId",
                "clientId",
                "jobId",
                "jobState",
                "controlUrl",
                "apiToken",
            )
            if key in query
        }

        return {
            "access_token": decrypted.get(
                "accessToken",
                decrypted.get(
                    "access_token",
                    query.get("access_token"),
                ),
            ),
            "drive_id": decrypted.get(
                "driveId",
                decrypted.get(
                    "drive_id",
                    query.get("drive_id"),
                ),
            ),
            "remote_directory": decrypted.get(
                "remoteDirectory",
                decrypted.get(
                    "remote_directory",
                    query.get("remote_directory"),
                ),
            ),
            "refresh_token": decrypted.get(
                "refreshToken",
                decrypted.get("refresh_token"),
            ),
            "client_id": decrypted.get(
                "clientId",
                decrypted.get("client_id"),
            ),
            "client_secret": decrypted.get(
                "clientSecret",
                decrypted.get("client_secret"),
            ),
            "tenant_id": decrypted.get(
                "tenantId",
                decrypted.get("tenant_id"),
            ),
            "token_url": decrypted.get(
                "tokenUrl",
                decrypted.get("token_url"),
            ),
            "user_email": decrypted.get(
                "userEmail",
                decrypted.get(
                    "user_email",
                    query.get("user_email"),
                ),
            ),
            "site_url": decrypted.get(
                "siteUrl",
                decrypted.get(
                    "site_url",
                    query.get("site_url"),
                ),
            ),
            "timeout": decrypted.get(
                "timeout",
                self.CONNECTION_TIMEOUT,
            ),
        }

    def _apply_query_credentials(
        self,
        query: dict[str, Any],
    ) -> None:

        query_config = self._credentials_from_query(query)

        query_config = {
            key: value
            for key, value in query_config.items()
            if value is not None
        }

        self.config = self._validate_and_build_config(
            {
                **self.config,
                **query_config,
            }
        )

    def _get_connection_credentials(self) -> dict[str, Any]:
        """Return credentials for downstream encryption.

        Never log this object because it contains OAuth credentials.
        """

        return {
            "accessToken": self.config.get("access_token"),
            "driveId": self.config.get("drive_id"),
            "refreshToken": self.config.get("refresh_token"),
            "clientId": self.config.get("client_id"),
            "clientSecret": self.config.get("client_secret"),
            "tenantId": self.config.get("tenant_id"),
            "tokenUrl": self.config.get("token_url"),
            "userEmail": self.config.get("user_email"),
            "siteUrl": self.config.get("site_url"),
            "remoteDirectory": self.config.get(
                "remote_directory"
            ),
        }

    # ------------------------------------------------------------------
    # PATH AND GRAPH HELPERS
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_remote_path(
        remote_path: str,
    ) -> str:

        if (
            not isinstance(remote_path, str)
            or not remote_path.strip()
        ):
            raise ValueError(
                "remote_directory cannot be empty"
            )

        normalized = posixpath.normpath(
            "/" + remote_path.strip().lstrip("/")
        )

        if (
            normalized == "/.."
            or normalized.startswith("/../")
        ):
            raise ValueError(
                "Parent directory traversal is not allowed"
            )

        return normalized

    @staticmethod
    def _encode_path(path: str) -> str:

        return "/".join(
            quote(part, safe="")
            for part in path.strip("/").split("/")
            if part
        )

    @staticmethod
    def _timestamp_to_iso(
        timestamp: float | None = None,
    ) -> str:

        value = (
            timestamp
            if timestamp is not None
            else datetime.now(timezone.utc).timestamp()
        )

        return (
            datetime.fromtimestamp(
                value,
                tz=timezone.utc,
            )
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _parse_graph_datetime(
        value: str | None,
    ) -> float:

        if not value:
            return 0.0

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if parsed.tzinfo is None:
                parsed = parsed.replace(
                    tzinfo=timezone.utc
                )

            return parsed.timestamp()

        except (TypeError, ValueError):
            logger.debug(
                "Unrecognized Microsoft Graph timestamp: %s",
                value,
            )
            return 0.0

    @staticmethod
    def _item_remote_path(
        item: dict[str, Any],
    ) -> str:

        name = item.get("name") or ""

        parent_path = (
            (item.get("parentReference") or {}).get("path")
            or ""
        )

        marker = "root:"

        if marker in parent_path:
            parent_path = parent_path.split(
                marker,
                1,
            )[1]

        elif "/root" in parent_path:
            parent_path = parent_path.split(
                "/root",
                1,
            )[1]

        parent_path = parent_path.rstrip("/")

        return (
            posixpath.normpath(
                f"{parent_path}/{name}"
            )
            if parent_path
            else f"/{name}"
        )

    @staticmethod
    def _is_within_root(
        item_path: str,
        root_path: str,
    ) -> bool:

        root = posixpath.normpath(root_path)
        candidate = posixpath.normpath(item_path)

        try:
            return (
                posixpath.commonpath(
                    (root, candidate)
                )
                == root
            )
        except ValueError:
            return False

    # ------------------------------------------------------------------
    # AUTHENTICATION
    # ------------------------------------------------------------------

    async def _generate_access_token(
        self,
        client: httpx.AsyncClient,
    ) -> None:

        tenant_id = self.config.get("tenant_id")
        client_id = self.config.get("client_id")
        client_secret = self.config.get("client_secret")

        token_url = self.config.get("token_url") or (
            f"https://login.microsoftonline.com/"
            f"{tenant_id}/oauth2/v2.0/token"
            if tenant_id
            else None
        )

        if not all(
            (
                tenant_id,
                client_id,
                client_secret,
                token_url,
            )
        ):
            raise ValueError(
                "Provide access_token OR tenant_id, client_id and client_secret"
            )

        response = await client.post(
            token_url,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "client_credentials",
                "scope": "https://graph.microsoft.com/.default",
            },
        )

        if response.status_code >= 400:
            detail = (
                response.json()
                if response.headers.get(
                    "content-type",
                    "",
                ).startswith("application/json")
                else response.text
            )

            raise PermissionError(
                f"Microsoft token generation failed: {detail}"
            )

        token_data = response.json()
        token = token_data.get("access_token")

        if not token:
            raise PermissionError(
                "Microsoft token endpoint did not return access_token"
            )

        self.config["access_token"] = token

    async def _ensure_access_token(
        self,
        client: httpx.AsyncClient,
    ) -> None:

        if self.config.get("access_token"):
            return

        await self._generate_access_token(client)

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

            payload = await self._graph_get(
                client,
                url,
            )

        elif site_url:
            parsed = urlparse(site_url)

            if not parsed.scheme or not parsed.netloc:
                raise ValueError(
                    "site_url must be an absolute SharePoint URL"
                )

            server_relative_path = parsed.path.rstrip("/")

            if not server_relative_path:
                raise ValueError(
                    "site_url must include the SharePoint site path"
                )

            site_url_graph = (
                f"{self.GRAPH_BASE_URL}/sites/"
                f"{parsed.netloc}:"
                f"{quote(server_relative_path, safe='/')}"
            )

            site = await self._graph_get(
                client,
                site_url_graph,
            )

            site_id = site.get("id")

            if not site_id:
                raise FileNotFoundError(
                    "SharePoint site could not be resolved from site_url"
                )

            payload = await self._graph_get(
                client,
                (
                    f"{self.GRAPH_BASE_URL}/sites/"
                    f"{quote(site_id, safe='')}/drive"
                ),
            )

        else:
            raise ValueError(
                "drive_id is optional, but provide user_email "
                "or site_url so the target drive can be resolved"
            )

        drive_id = payload.get("id")

        if not drive_id:
            raise FileNotFoundError(
                "Microsoft Graph did not return a drive ID"
            )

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
            f"https://login.microsoftonline.com/"
            f"{tenant_id}/oauth2/v2.0/token"
            if tenant_id
            else None
        )

        if not all(
            (
                refresh_token,
                client_id,
                client_secret,
                token_url,
            )
        ):
            raise PermissionError(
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
                "scope": (
                    "https://graph.microsoft.com/.default "
                    "offline_access"
                ),
            },
        )

        response.raise_for_status()

        token_data = response.json()

        self.config["access_token"] = token_data[
            "access_token"
        ]

        if token_data.get("refresh_token"):
            self.config["refresh_token"] = token_data[
                "refresh_token"
            ]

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

        headers = {
            "Authorization": (
                f"Bearer {self.config['access_token']}"
            ),
            "Accept": "application/json",
            "Prefer": (
                f"odata.maxpagesize="
                f"{self.DEFAULT_GRAPH_PAGE_SIZE}"
            ),
        }

        if "delta" in url.lower():
            headers["deltaExcludeParent"] = "true"

        for attempt in range(self.MAX_RETRIES + 1):

            response = await client.get(
                url,
                headers=headers,
                params=params,
            )

            if (
                response.status_code == 401
                and retry_auth
                and attempt == 0
            ):
                await self._refresh_access_token(client)

                headers["Authorization"] = (
                    f"Bearer {self.config['access_token']}"
                )

                continue

            if (
                response.status_code in (429, 503, 504)
                and attempt < self.MAX_RETRIES
            ):
                retry_after = response.headers.get(
                    "Retry-After"
                )

                try:
                    delay = (
                        min(float(retry_after), 30.0)
                        if retry_after
                        else 2 ** attempt
                    )
                except ValueError:
                    delay = 2 ** attempt

                await asyncio.sleep(delay)
                continue

            if response.status_code == 410:
                raise RuntimeError(
                    "DELTA_RESYNC_REQUIRED: Microsoft Graph "
                    "invalidated the saved delta token. "
                    "Restart initial enumeration."
                )

            response.raise_for_status()

            payload = response.json()

            if not isinstance(payload, dict):
                raise ValueError(
                    "Microsoft Graph returned an invalid JSON response"
                )

            return payload

        raise TimeoutError(
            "Microsoft Graph request retry limit exceeded"
        )

    async def _resolve_folder(
        self,
        client: httpx.AsyncClient,
        drive_id: str,
        remote_directory: str,
    ) -> dict[str, Any]:

        encoded_path = self._encode_path(
            remote_directory
        )

        url = (
            f"{self.GRAPH_BASE_URL}/drives/"
            f"{quote(drive_id, safe='')}/root:/{encoded_path}"
        )

        item = await self._graph_get(
            client,
            url,
        )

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
            "syncStatus": "INITIAL_SYNC",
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
            raise ValueError(
                "cursorData must be a dictionary or null"
            )

        pending_items = cursor.get(
            "pendingItems",
            [],
        )

        if not isinstance(pending_items, list):
            raise ValueError(
                "cursorData.pendingItems must be a list"
            )

        if not all(
            isinstance(item, dict)
            for item in pending_items
        ):
            raise ValueError(
                "Every cursorData.pendingItems entry must be a dictionary"
            )

        link_keys = (
            "nextLink",
            "deltaLink",
            "pendingNextLink",
            "pendingDeltaLink",
        )

        for key in link_keys:
            value = cursor.get(key)

            if value is not None and not isinstance(value, str):
                raise ValueError(
                    f"cursorData.{key} must be a string or null"
                )

        sync_status = cursor.get(
            "syncStatus",
            "INITIAL_SYNC",
        )

        allowed_statuses = {
            "INITIAL_SYNC",
            "INCREMENTAL_SYNC",
            "COMPLETED",
        }

        if sync_status not in allowed_statuses:
            raise ValueError(
                "cursorData.syncStatus is invalid"
            )

        return {
            "syncStatus": sync_status,
            "nextLink": cursor.get("nextLink"),
            "deltaLink": cursor.get("deltaLink"),
            "pendingItems": pending_items,
            "pendingNextLink": cursor.get(
                "pendingNextLink"
            ),
            "pendingDeltaLink": cursor.get(
                "pendingDeltaLink"
            ),
            "folderId": cursor.get("folderId"),
            "driveId": cursor.get("driveId"),
            "remoteDirectory": cursor.get(
                "remoteDirectory"
            ),
            "lastCheckedAt": cursor.get(
                "lastCheckedAt"
            ),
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

        if not self._is_within_root(
            remote_path,
            root_path,
        ):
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

        if isinstance(exc, PermissionError):
            return (
                401,
                str(exc) or "Microsoft authentication failed.",
            )

        if isinstance(
            exc,
            (FileNotFoundError, NotADirectoryError),
        ):
            return 404, str(exc)

        if isinstance(
            exc,
            (
                socket.timeout,
                TimeoutError,
                httpx.TimeoutException,
            ),
        ):
            return (
                504,
                "Microsoft Graph request timed out.",
            )

        if isinstance(exc, httpx.HTTPStatusError):
            status = exc.response.status_code

            if status == 401:
                return (
                    401,
                    "Microsoft Graph authentication failed.",
                )

            if status == 403:
                return (
                    403,
                    "Permission denied. Check Microsoft Graph Files.Read permissions.",
                )

            if status == 404:
                return (
                    404,
                    "The requested OneDrive folder or item was not found.",
                )

            if status == 429:
                return (
                    429,
                    "Microsoft Graph throttled the request. Retry later.",
                )

            if status >= 500:
                return (
                    502,
                    "Microsoft Graph service returned an error.",
                )

            return (
                400,
                f"Microsoft Graph request failed with HTTP {status}.",
            )

        if isinstance(exc, (ValueError, TypeError)):
            return 400, str(exc)

        if isinstance(exc, httpx.HTTPError):
            return (
                502,
                "Microsoft Graph network or protocol error.",
            )

        if "DELTA_RESYNC_REQUIRED" in str(exc):
            return 409, str(exc)

        return (
            500,
            "Unexpected error while processing OneDrive metadata.",
        )

    def _build_response(
        self,
        *,
        files: list[dict[str, Any]],
        cursor_data: dict[str, Any] | None,
        status: str,
        status_code: int,
        reason: str,
        scan_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:

        response = {
            "provider": "ONEDRIVE",
            "agentStatus": {
                "status": status,
                "statusCode": status_code,
                "reason": reason,
            },
        }

        if status == "SUCCESS":
            response.update({
                "credentials": self._get_connection_credentials(),
                "total_files_scanned": len(files),
                "remaining_files": None,
                "batch_count": len(files),
                "files": files,
                "cursorData": cursor_data,
            })

        else:
            response.update({
                "credentials": self._get_connection_credentials(),
                "total_files_scanned": None,
                "remaining_files": None,
                "batch_count": 0,
                "files": files,
                "cursorData": cursor_data,
                "scanMetaData": scan_metadata,
            })

        return response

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
        """Return at most batch_size OneDrive file metadata records.

        The caller persists the complete cursorData and invokes the
        handler again when hasMore is True.

        The handler never triggers another workflow.
        """

        if query is not None:
            try:
                self._apply_query_credentials(query)

            except Exception as exc:
                code, reason = self._get_failure_details(exc)

                return self._build_response(
                    files=[],
                    cursor_data=None,
                    status="FAILED",
                    status_code=code,
                    reason=reason,
                    scan_metadata={
                        "batch_size": batch_size,
                    },
                )

            if cursor is None:
                cursor = (
                    query.get("jobInfo") or {}
                ).get("cursorData")

        if cursor is None:
            cursor = self.query_cursor_data

        state: dict[str, Any] | None = None

        try:
            if (
                not isinstance(batch_size, int)
                or isinstance(batch_size, bool)
                or batch_size <= 0
            ):
                raise ValueError(
                    "batch_size must be a positive integer"
                )

            if not self.config.get("remote_directory"):
                raise ValueError(
                    "remote_directory must be configured in OneDriveHandler"
                )

            state = self._validate_cursor(cursor)

            remote_directory = self.config[
                "remote_directory"
            ]

            files: list[dict[str, Any]] = []

            last_file_path = state.get(
                "lastFilePath"
            )

            last_checked_at = state.get(
                "lastCheckedAt"
            )

            timeout = httpx.Timeout(
                self.config["timeout"]
            )

            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=True,
            ) as client:

                await self._ensure_access_token(client)

                drive_id = (
                    self.config.get("drive_id")
                    or state.get("driveId")
                )

                if not drive_id:
                    drive_id = await self._resolve_drive(
                        client
                    )

                self.config["drive_id"] = drive_id

                # Validate cursor ownership.
                if (
                    state.get("driveId")
                    and state["driveId"] != drive_id
                ):
                    raise ValueError(
                        "cursorData belongs to a different OneDrive drive"
                    )

                if (
                    state.get("remoteDirectory")
                    and state["remoteDirectory"] != remote_directory
                ):
                    raise ValueError(
                        "cursorData belongs to a different remote_directory"
                    )

                # Resolve configured root folder once.
                folder_id = state.get("folderId")

                if not folder_id:
                    folder = await self._resolve_folder(
                        client,
                        drive_id,
                        remote_directory,
                    )

                    folder_id = folder["id"]

                state["folderId"] = folder_id
                state["driveId"] = drive_id
                state["remoteDirectory"] = remote_directory

                delta_endpoint = (
                    f"{self.GRAPH_BASE_URL}/drives/"
                    f"{quote(drive_id, safe='')}/items/"
                    f"{quote(folder_id, safe='')}/delta"
                )

                # ------------------------------------------------------
                # STEP 1: PROCESS PENDING ITEMS FIRST
                # ------------------------------------------------------

                pending_items = state["pendingItems"]

                if pending_items:

                    remaining_pending = []

                    for index, item in enumerate(
                        pending_items
                    ):

                        metadata = self._get_file_metadata(
                            item,
                            remote_directory,
                        )

                        if metadata is not None:
                            files.append(metadata)

                            last_file_path = metadata[
                                "remotePath"
                            ]

                            last_checked_at = (
                                self._timestamp_to_iso(
                                    metadata["modifiedTime"]
                                )
                            )

                        # Stop when application batch is full.
                        if len(files) >= batch_size:
                            remaining_pending = (
                                pending_items[index + 1:]
                            )
                            break

                    state["pendingItems"] = (
                        remaining_pending
                    )

                    # Pending data still exists.
                    # Do not fetch another Graph page.
                    if state["pendingItems"]:

                        state["hasMore"] = True
                        state["lastFilePath"] = (
                            last_file_path
                        )
                        state["lastCheckedAt"] = (
                            last_checked_at
                            or self._timestamp_to_iso()
                        )
                        state["lastBatchCount"] = len(files)

                        return self._build_response(
                            files=files,
                            cursor_data=state,
                            status="SUCCESS",
                            status_code=200,
                            reason=(
                                "OneDrive pending metadata batch "
                                "retrieved successfully."
                            ),
                        )

                    # Pending items are fully consumed.
                    # Resume the exact Graph continuation URL.
                    state["nextLink"] = (
                        state.get("pendingNextLink")
                    )

                    # Commit pendingDeltaLink only when there is
                    # no next Graph page remaining.
                    if (
                        not state["nextLink"]
                        and state.get("pendingDeltaLink")
                    ):
                        state["deltaLink"] = (
                            state["pendingDeltaLink"]
                        )

                        state["syncStatus"] = "COMPLETED"

                    state["pendingNextLink"] = None
                    state["pendingDeltaLink"] = None

                # ------------------------------------------------------
                # STEP 2: FETCH GRAPH PAGES
                # ------------------------------------------------------

                while len(files) < batch_size:

                    request_url = state.get(
                        "nextLink"
                    )

                    params = None

                    # Priority:
                    # 1. nextLink - continue current delta cycle.
                    # 2. deltaLink - start incremental cycle.
                    # 3. delta endpoint - initial sync.
                    if not request_url:

                        if state.get("deltaLink"):

                            request_url = state[
                                "deltaLink"
                            ]

                            state["syncStatus"] = (
                                "INCREMENTAL_SYNC"
                            )

                        else:

                            request_url = delta_endpoint

                            params = {
                                "$top": min(
                                    batch_size,
                                    self.DEFAULT_GRAPH_PAGE_SIZE,
                                ),
                                "$select": (
                                    "id,name,size,"
                                    "lastModifiedDateTime,"
                                    "parentReference,"
                                    "file,folder,deleted,"
                                    "webUrl,eTag,cTag"
                                ),
                            }

                            if (
                                state["syncStatus"]
                                == "INITIAL_SYNC"
                            ):
                                state["syncStatus"] = (
                                    "INITIAL_SYNC"
                                )

                    page = await self._graph_get(
                        client,
                        request_url,
                        params=params,
                    )

                    page_items = page.get("value") or []

                    page_next_link = page.get(
                        "@odata.nextLink"
                    )

                    page_delta_link = page.get(
                        "@odata.deltaLink"
                    )

                    if not isinstance(page_items, list):
                        raise ValueError(
                            "Microsoft Graph delta response "
                            "'value' must be a list"
                        )

                    # --------------------------------------------------
                    # STEP 3: PROCESS CURRENT GRAPH PAGE
                    # --------------------------------------------------

                    remaining_items = []

                    for index, item in enumerate(
                        page_items
                    ):

                        metadata = self._get_file_metadata(
                            item,
                            remote_directory,
                        )

                        if metadata is not None:
                            files.append(metadata)

                            last_file_path = metadata[
                                "remotePath"
                            ]

                            last_checked_at = (
                                self._timestamp_to_iso(
                                    metadata["modifiedTime"]
                                )
                            )

                        # Batch is full. Preserve all unprocessed
                        # Graph items, including folders/deleted
                        # entries, so page processing can resume.
                        if len(files) >= batch_size:

                            remaining_items = (
                                page_items[index + 1:]
                            )

                            break

                    # --------------------------------------------------
                    # STEP 4: SAVE PENDING PAGE DATA
                    # --------------------------------------------------

                    if remaining_items:

                        state["pendingItems"] = (
                            remaining_items
                        )

                        state["pendingNextLink"] = (
                            page_next_link
                        )

                        state["pendingDeltaLink"] = (
                            page_delta_link
                        )

                        # Do not advance nextLink while the
                        # current page still has unprocessed items.
                        state["nextLink"] = None

                        state["hasMore"] = True

                        break

                    # --------------------------------------------------
                    # STEP 5: CURRENT PAGE FULLY CONSUMED
                    # --------------------------------------------------

                    state["pendingItems"] = []
                    state["pendingNextLink"] = None
                    state["pendingDeltaLink"] = None

                    if page_next_link:

                        # More Graph pages exist.
                        # Save nextLink and continue only if
                        # the current application batch has room.
                        state["nextLink"] = (
                            page_next_link
                        )

                        if len(files) >= batch_size:
                            break

                        continue

                    if page_delta_link:

                        # No nextLink means the delta cycle
                        # reached its final page.
                        state["nextLink"] = None

                        state["deltaLink"] = (
                            page_delta_link
                        )

                        state["syncStatus"] = "COMPLETED"

                        break

                    # Graph should return either nextLink
                    # or deltaLink for a delta response.
                    raise RuntimeError(
                        "Microsoft Graph delta response "
                        "did not contain nextLink or deltaLink"
                    )

            # ----------------------------------------------------------
            # STEP 6: FINAL CURSOR STATE
            # ----------------------------------------------------------

            state["lastFilePath"] = last_file_path

            state["lastCheckedAt"] = (
                last_checked_at
                or self._timestamp_to_iso()
            )

            state["lastBatchCount"] = len(files)

            state["hasMore"] = bool(
                state.get("pendingItems")
                or state.get("pendingNextLink")
                or state.get("nextLink")
            )

            return self._build_response(
                files=files,
                cursor_data=state,
                status="SUCCESS",
                status_code=200,
                reason=(
                    "OneDrive metadata scanned successfully."
                ),
            )

        except Exception as exc:

            status_code, reason = (
                self._get_failure_details(exc)
            )

            logger.exception(
                "OneDrive metadata scan failed. "
                "Drive: %s, directory: %s, status: %s",
                self.config.get("drive_id"),
                self.config.get("remote_directory"),
                status_code,
            )

            return self._build_response(
                files=[],
                cursor_data=state,
                status="FAILED",
                status_code=status_code,
                reason=reason,
                scan_metadata={
                    "batch_size": batch_size,
                    "cursor": state,
                },
            )

