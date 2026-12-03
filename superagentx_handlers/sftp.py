import base64
import errno
import logging
import posixpath
import socket
import stat
import textwrap
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import asyncssh
from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)


class SFTPHandler(BaseHandler):
    """
    SFTPHandler provides asynchronous utility methods for interacting
    with remote SFTP servers using AsyncSSH.

    Authentication:
        - Private key content authentication
        - Private key file-path authentication
        - Password authentication

    Connection credentials are injected through __init__ by the CLI Worker.

    Supported operations:
        - list_files
        - download_file
        - upload_file
        - delete_file
        - create_directory
        - get_file_info
        - scan_metadata

    Private key authentication accepts either:
        - private_key: decrypted private-key content
        - private_key_path: path to an existing private-key file

    Exactly one authentication method must be supplied:
        private_key, private_key_path, or password.
    """

    CONNECTION_TIMEOUT = 30

    def __init__(
        self,
        host: str,
        username: str,
        private_key: str | None = None,
        private_key_path: str | None = None,
        password: str | None = None,
        port: int = 22,
        protocol: str = "sftp",
        private_key_passphrase: str | None = None,
        remote_directory: str | None = None,
        local_path: str | None = None,
        known_hosts: str | None = None,
        **kwargs,
    ):
        """
        Initialize SFTP connection configuration.

        Args:
            host: SFTP server hostname or IP address.
            username: SFTP username.
            private_key: Decrypted SSH private-key content.
            private_key_path: Path to an SSH private-key file.
            password: SFTP password, if password authentication is used.
            port: SFTP server port. Defaults to 22.
            protocol: Connection protocol. Only sftp is supported.
            private_key_passphrase: Optional private-key passphrase.
            remote_directory: Configured remote directory.
            local_path: Local directory used for downloads.
            known_hosts: Optional path to a custom SSH known_hosts file.

        Exactly one authentication method must be supplied:
            private_key OR private_key_path OR password.
        """

        super().__init__(**kwargs)

        if not isinstance(protocol, str) or protocol.lower() != "sftp":
            raise ValueError("Only SFTP protocol is supported")

        if not isinstance(host, str) or not host.strip():
            raise ValueError("SFTP host is required")

        if not isinstance(username, str) or not username.strip():
            raise ValueError("SFTP username is required")

        try:
            port = int(port)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "SFTP port must be a valid integer"
            ) from exc

        if not 1 <= port <= 65535:
            raise ValueError(
                "SFTP port must be between 1 and 65535"
            )

        auth_methods = [
            bool(private_key),
            bool(private_key_path),
            bool(password),
        ]

        if sum(auth_methods) != 1:
            raise ValueError(
                "Provide exactly one authentication method: "
                "private_key, private_key_path, or password"
            )

        if private_key_passphrase and not (private_key or private_key_path):
            raise ValueError(
                "private_key_passphrase requires private key authentication"
            )

        if private_key_path:
            key_path = Path(private_key_path).expanduser()
            if not key_path.is_file():
                raise ValueError(
                    f"SSH private key file does not exist: {private_key_path}"
                )
            private_key_path = str(key_path)

        if known_hosts:
            known_hosts_path = Path(known_hosts).expanduser()

            if not known_hosts_path.is_file():
                raise ValueError(
                    f"SSH known_hosts file does not exist: {known_hosts}"
                )

            known_hosts = str(known_hosts_path)

        self.config = {
            "protocol": protocol.lower(),
            "host": host.strip(),
            "port": port,
            "username": username.strip(),
            "private_key": private_key,
            "private_key_path": private_key_path,
            "private_key_passphrase": private_key_passphrase,
            "password": password,
            "authentication_type": (
                "private_key" if private_key or private_key_path else "password"
            ),
            "remote_directory": remote_directory,
            "local_path": local_path,
            "known_hosts": known_hosts,
        }

    # ---------------------------------------------------------
    # CONNECTION CREDENTIALS
    # ---------------------------------------------------------

    def _get_connection_credentials(self) -> dict[str, Any]:
        """
        Return connection credentials for the next agent.

        As agreed, decrypted authentication material is included
        in the credentials object.
        """

        credentials = {
            "protocol": self.config["protocol"],
            "host": self.config["host"],
            "port": self.config["port"],
            "username": self.config["username"],
            "authenticationType": self.config["authentication_type"],
            "remoteDirectory": self.config["remote_directory"],
            "localPath": self.config["local_path"],
        }

        if self.config["private_key"]:
            credentials["privateKey"] = self.config["private_key"]

        if self.config["private_key_path"]:
            credentials["privateKeyPath"] = self.config["private_key_path"]

        if self.config["password"]:
            credentials["password"] = self.config["password"]

        if self.config["known_hosts"]:
            credentials["knownHosts"] = self.config["known_hosts"]

        if self.config["private_key_passphrase"]:
            credentials["privateKeyPassphrase"] = (
                self.config["private_key_passphrase"]
            )

        return credentials

    # ---------------------------------------------------------
    # PRIVATE KEY
    # ---------------------------------------------------------

    def _load_private_key(self):
        """Load an SSH private key from content or a configured file path."""

        private_key = self.config.get("private_key")
        private_key_path = self.config.get("private_key_path")
        passphrase = self.config.get("private_key_passphrase")

        if private_key_path:
            key_path = Path(private_key_path).expanduser()
            if not key_path.is_file():
                raise ValueError(
                    f"SSH private key file does not exist: {private_key_path}"
                )
            return asyncssh.read_private_key(
                str(key_path), passphrase=passphrase
            )

        if not private_key:
            raise ValueError(
                "SSH private key content or private key path is required"
            )

        if isinstance(private_key, bytes):
            private_key = private_key.decode("utf-8")

        private_key = private_key.strip()

        # Accept Base64-encoded OpenSSH private-key data as before.
        if "-----BEGIN " not in private_key:
            compact_key = "".join(private_key.split())
            try:
                decoded_key = base64.b64decode(compact_key, validate=True)
            except Exception as exc:
                raise ValueError("Invalid Base64 private key") from exc

            if not decoded_key.startswith(b"openssh-key-v1\x00"):
                raise ValueError("Unsupported private key format")

            private_key = (
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                + textwrap.fill(compact_key, 70)
                + "\n-----END OPENSSH PRIVATE KEY-----\n"
            )

        private_key = private_key.replace("\\n", "\n")
        return asyncssh.import_private_key(
            private_key, passphrase=passphrase
        )

    # ---------------------------------------------------------
    # CONNECTION
    # ---------------------------------------------------------

    @asynccontextmanager
    async def _connection(self):
        """Open and reliably close an asynchronous SSH/SFTP connection."""

        connection_options = {
            "host": self.config["host"],
            "port": self.config["port"],
            "username": self.config["username"],
            "connect_timeout": self.CONNECTION_TIMEOUT,
            # AsyncSSH verifies the server against the user's known_hosts by default.
        }

        if self.config["known_hosts"]:
            connection_options["known_hosts"] = self.config["known_hosts"]

        if self.config["authentication_type"] == "private_key":
            connection_options["client_keys"] = [self._load_private_key()]
            connection_options["password"] = None
        else:
            connection_options["client_keys"] = []
            connection_options["password"] = self.config["password"]

        conn = None
        try:
            conn = await asyncssh.connect(**connection_options)
            async with conn.start_sftp_client() as sftp:
                logger.info(
                    "SFTP connection established. Host: %s, port: %s",
                    self.config["host"],
                    self.config["port"],
                )
                yield conn, sftp
        except Exception:
            logger.exception(
                "SFTP connection or operation failed. Host: %s",
                self.config["host"],
            )
            raise
        finally:
            if conn is not None:
                conn.close()
                await conn.wait_closed()

    # ---------------------------------------------------------
    # REMOTE DIRECTORY HELPER
    # ---------------------------------------------------------

    @staticmethod
    async def _ensure_remote_directory(sftp, remote_path: str) -> None:
        """Create a remote directory and missing parent directories."""

        if not remote_path or not remote_path.strip():
            raise ValueError("Remote directory path cannot be empty")

        normalized_path = posixpath.normpath(remote_path)
        if normalized_path in (".", "/"):
            return

        absolute = normalized_path.startswith("/")
        current = "/" if absolute else ""

        for folder in normalized_path.strip("/").split("/"):
            if not folder or folder == ".":
                continue
            if folder == "..":
                raise ValueError("Parent directory traversal is not allowed")

            current = posixpath.join(current, folder)
            try:
                attributes = await sftp.stat(current)
                permissions = attributes.permissions
                if permissions is not None and not stat.S_ISDIR(permissions):
                    raise NotADirectoryError(
                        f"Remote path is not a directory: {current}"
                    )
            except (asyncssh.SFTPNoSuchFile, asyncssh.SFTPNoSuchPath):
                await sftp.mkdir(current)

    # ---------------------------------------------------------
    # LIST FILES
    # ---------------------------------------------------------

    @tool
    async def list_files(self, remote_path: str | None = None):
        """List files and directories in a remote path."""

        remote_path = remote_path or self.config["remote_directory"] or "."
        try:
            async with self._connection() as (_, sftp):
                entries = await sftp.readdir(remote_path)
                return {
                    "status": "success",
                    "path": remote_path,
                    "files": [
                        {
                            "name": entry.filename,
                            "size": entry.attrs.size,
                            "modifiedTime": entry.attrs.mtime,
                            "isDirectory": bool(
                                entry.attrs.permissions is not None
                                and stat.S_ISDIR(entry.attrs.permissions)
                            ),
                        }
                        for entry in entries
                    ],
                }
        except Exception as exc:
            logger.exception("Error listing SFTP files")
            return {"status": "failed", "error": self._get_failure_details(exc)[1]}

    # ---------------------------------------------------------
    # DOWNLOAD FILE
    # ---------------------------------------------------------

    @tool
    async def download_file(self, remote_path: str, local_path: str | None = None):
        """Download a remote file to the local machine."""

        destination = local_path or self.config["local_path"]
        if not destination:
            raise ValueError("local_path must be provided for downloading")

        try:
            local_file = Path(destination)
            local_file.parent.mkdir(parents=True, exist_ok=True)
            async with self._connection() as (_, sftp):
                await sftp.get(remote_path, str(local_file))
            return {
                "status": "success",
                "remoteFile": remote_path,
                "localFile": str(local_file),
            }
        except Exception as exc:
            logger.exception("Error downloading SFTP file")
            return {"status": "failed", "error": self._get_failure_details(exc)[1]}

    # ---------------------------------------------------------
    # UPLOAD FILES
    # ---------------------------------------------------------

    @tool
    async def upload_file(self, local_path: str, remote_path: str | None = None):
        """Upload regular files inside a local directory (non-recursive)."""

        remote_path = remote_path or self.config["remote_directory"]
        if not remote_path:
            raise ValueError("remote_path must be provided for uploading")

        try:
            local_directory = Path(local_path)
            if not local_directory.is_dir():
                raise ValueError("Local path is not a directory")

            async with self._connection() as (_, sftp):
                await self._ensure_remote_directory(sftp, remote_path)
                uploaded_files = []
                for entry in local_directory.iterdir():
                    if not entry.is_file():
                        continue
                    remote_file = posixpath.join(remote_path, entry.name)
                    await sftp.put(str(entry), remote_file)
                    uploaded_files.append(remote_file)
            return {
                "status": "success",
                "uploadedCount": len(uploaded_files),
                "uploadedFiles": uploaded_files,
            }
        except Exception as exc:
            logger.exception("Error uploading SFTP files")
            return {"status": "failed", "error": self._get_failure_details(exc)[1]}

    # ---------------------------------------------------------
    # DELETE FILE
    # ---------------------------------------------------------

    @tool
    async def delete_file(self, remote_path: str):
        """Delete a remote file."""

        try:
            async with self._connection() as (_, sftp):
                await sftp.remove(remote_path)
            return {"status": "success", "deletedFile": remote_path}
        except Exception as exc:
            logger.exception("Error deleting SFTP file")
            return {"status": "failed", "error": self._get_failure_details(exc)[1]}

    # ---------------------------------------------------------
    # CREATE DIRECTORY
    # ---------------------------------------------------------

    @tool
    async def create_directory(self, remote_path: str):
        """Create a remote directory, including missing parents."""

        try:
            async with self._connection() as (_, sftp):
                await self._ensure_remote_directory(sftp, remote_path)
            return {"status": "success", "directoryCreated": remote_path}
        except Exception as exc:
            logger.exception("Error creating SFTP directory")
            return {"status": "failed", "error": self._get_failure_details(exc)[1]}

    # ---------------------------------------------------------
    # GET FILE INFO
    # ---------------------------------------------------------

    @tool
    async def get_file_info(self, remote_path: str):
        """Get metadata of a remote file or directory."""

        try:
            async with self._connection() as (_, sftp):
                attributes = await sftp.stat(remote_path)
            return {
                "status": "success",
                "file": remote_path,
                "size": attributes.size,
                "modifiedTime": attributes.mtime,
                "isDirectory": bool(
                    attributes.permissions is not None
                    and stat.S_ISDIR(attributes.permissions)
                ),
            }
        except Exception as exc:
            logger.exception("Error getting SFTP file information")
            return {"status": "failed", "error": self._get_failure_details(exc)[1]}

    # ---------------------------------------------------------
    # METADATA DISCOVERY
    # ---------------------------------------------------------

    @staticmethod
    def _get_file_metadata(
        remote_path: str,
        file_attr: Any,
    ) -> dict[str, Any]:
        """Extract metadata from an SFTP file."""

        return {
            "filename": posixpath.basename(remote_path),
            "remotePath": remote_path,
            "size": file_attr.size,
            "modifiedTime": file_attr.mtime,
        }

    @staticmethod
    def _is_within_root(remote_path: str, root_path: str) -> bool:
        """Return whether a normalized remote path stays inside the scan root."""

        root = posixpath.normpath(root_path)
        candidate = posixpath.normpath(remote_path)

        try:
            return posixpath.commonpath((root, candidate)) == root
        except ValueError:
            # Different path roots or incompatible path forms.
            return False

    async def _scan_directory(self, sftp, root_path: str) -> list[dict[str, Any]]:
        """
        Recursively scan regular files under root_path.

        Parent/current directory entries are ignored, paths are restricted to
        the configured root, and symbolic links are not followed.
        """

        root_path = posixpath.normpath(root_path)
        files: list[dict[str, Any]] = []
        directories = [root_path]
        visited_directories: set[str] = set()

        while directories:
            current_path = posixpath.normpath(directories.pop())

            if current_path in visited_directories:
                continue

            if not self._is_within_root(current_path, root_path):
                logger.warning(
                    "Skipping directory outside configured SFTP root: %s",
                    current_path,
                )
                continue

            visited_directories.add(current_path)
            logger.debug("Scanning remote SFTP directory: %s", current_path)

            entries = await sftp.readdir(current_path)

            for entry in entries:
                # SFTP servers return these entries for every directory.
                # Never recurse into "." or "..".
                if entry.filename in (".", ".."):
                    continue

                remote_path = posixpath.normpath(
                    posixpath.join(current_path, entry.filename)
                )

                # Defend against path traversal or unexpected server entries.
                if not self._is_within_root(remote_path, root_path):
                    logger.warning(
                        "Skipping SFTP entry outside configured root: %s",
                        remote_path,
                    )
                    continue

                permissions = entry.attrs.permissions
                if permissions is None:
                    continue

                # S_ISDIR and S_ISREG are false for symbolic links, so links
                # are ignored and never followed.
                if stat.S_ISDIR(permissions):
                    directories.append(remote_path)

                elif stat.S_ISREG(permissions):
                    attributes = await sftp.stat(remote_path)
                    files.append(
                        self._get_file_metadata(remote_path, attributes)
                    )

        return files

    # ---------------------------------------------------------
    # TIMESTAMP HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp_to_iso(timestamp: float) -> str:
        """Convert Unix timestamp to ISO-8601 UTC timestamp."""

        return (
            datetime.fromtimestamp(
                timestamp,
                tz=timezone.utc,
            )
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _iso_to_timestamp(value: str) -> float:
        """Convert ISO-8601 timestamp to Unix timestamp."""

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                "cursor.lastCheckedAt must be a valid ISO timestamp"
            )

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

        except ValueError as exc:
            raise ValueError(
                "cursor.lastCheckedAt must be a valid ISO-8601 timestamp"
            ) from exc

        if parsed.tzinfo is None:
            raise ValueError(
                "cursor.lastCheckedAt must include a timezone"
            )

        return parsed.timestamp()

    # ---------------------------------------------------------
    # CURSOR VALIDATION
    # ---------------------------------------------------------

    @classmethod
    def _validate_cursor(
        cls,
        cursor: dict[str, Any] | None,
    ) -> tuple[float, str] | None:
        """
        Validate the Controller Tower cursor.

        Expected format:

        {
            "lastCheckedAt": "2026-11-19T10:26:41Z",
            "lastFilePath": "/upload/example.pdf",
            "hasMore": true
        }
        """

        if cursor is None:
            return None

        if not isinstance(cursor, dict):
            raise ValueError("cursor must be a dictionary")

        if "lastCheckedAt" not in cursor:
            raise ValueError(
                "cursor.lastCheckedAt is required"
            )

        if "lastFilePath" not in cursor:
            raise ValueError(
                "cursor.lastFilePath is required"
            )

        timestamp = cls._iso_to_timestamp(
            cursor["lastCheckedAt"]
        )

        last_file_path = cursor["lastFilePath"]

        if last_file_path is None:
            last_file_path = ""

        if not isinstance(last_file_path, str):
            raise ValueError(
                "cursor.lastFilePath must be a string or null"
            )

        return timestamp, last_file_path

    # ---------------------------------------------------------
    # FAILURE DETAILS
    # ---------------------------------------------------------

    @staticmethod
    def _get_failure_details(exc: Exception) -> tuple[int, str]:
        """Map AsyncSSH and SFTP errors to the existing status codes."""

        if isinstance(exc, asyncssh.PermissionDenied):
            return 401, "SFTP authentication failed."

        if isinstance(exc, asyncssh.HostKeyNotVerifiable):
            return 502, "SFTP server host-key verification failed."

        if isinstance(exc, asyncssh.SFTPPermissionDenied):
            return 403, "Permission denied for the requested SFTP operation."

        if isinstance(exc, (asyncssh.SFTPNoSuchFile, asyncssh.SFTPNoSuchPath)):
            return 404, "The requested remote path was not found."

        if isinstance(exc, PermissionError):
            return 403, "Permission denied for the requested SFTP operation."

        if isinstance(exc, FileNotFoundError):
            return 404, "The requested remote path was not found."

        if isinstance(exc, OSError):
            if exc.errno in (errno.EACCES, errno.EPERM):
                return 403, "Permission denied for the requested SFTP operation."
            if exc.errno == errno.ENOENT:
                return 404, "The requested remote path was not found."
            if exc.errno in (
                errno.ETIMEDOUT, errno.ECONNREFUSED,
                errno.EHOSTUNREACH, errno.ENETUNREACH,
            ):
                return 504, "SFTP connection or network operation failed."

        if isinstance(exc, (socket.timeout, TimeoutError, asyncssh.TimeoutError)):
            return 504, "SFTP connection timed out."

        if isinstance(exc, asyncssh.Error):
            return 502, "SFTP SSH protocol or connection error."

        if isinstance(exc, (ValueError, TypeError)):
            return 400, str(exc)

        return 500, "Unexpected error while processing the SFTP operation."

    # ---------------------------------------------------------
    # RESPONSE BUILDER
    # ---------------------------------------------------------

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
        """Build the standard SFTP metadata scan response."""

        response: dict[str, Any] = {
            "provider": "SFTP",
        }

        response["agentStatus"] = {
            "status": status,
            "statusCode": status_code,
            "reason": reason,
        }

        # Return the complete response for successful scans.
        if status == "SUCCESS":
            response.update({
                "credentials": self._get_connection_credentials(),
                "total_files_scanned": total_files_scanned,
                "remaining_files": remaining_files,
                "batch_count": batch_count,
                "files": files,
                "cursorData": cursor_data,
            })

        # Return the complete failure response only for 403.
        elif status == "FAILED" and status_code == 403:
            response.update({
                "credentials": self._get_connection_credentials(),
                "total_files_scanned": total_files_scanned,
                "remaining_files": remaining_files,
                "batch_count": batch_count,
                "files": files,
                "cursorData": cursor_data,
                "scanMetaData": scan_metadata,
            })

        # All other failures return only provider and agentStatus.
        return response


    # ---------------------------------------------------------
    # SCAN SFTP METADATA
    # ---------------------------------------------------------

    @tool
    async def scan_metadata(
        self,
        batch_size: int = 100,
        cursor: dict[str, Any] | None = None,
    ):
        """Recursively scan SFTP files and return one cursor-based batch."""

        root_path = self.config["remote_directory"]
        host = self.config["host"]

        try:
            if not isinstance(root_path, str) or not root_path.strip():
                raise ValueError(
                    "remote_directory must be configured in SFTPHandler"
                )
            if not isinstance(batch_size, int) or isinstance(batch_size, bool):
                raise ValueError("batch_size must be an integer")
            if batch_size <= 0:
                raise ValueError("batch_size must be greater than zero")

            cursor_key = self._validate_cursor(cursor)

            async with self._connection() as (_, sftp):
                all_files = await self._scan_directory(sftp, root_path)

            all_files.sort(
                key=lambda item: (item["modifiedTime"], item["remotePath"])
            )

            if cursor_key is not None:
                remaining_files = [
                    file for file in all_files
                    if (file["modifiedTime"], file["remotePath"]) > cursor_key
                ]
            else:
                remaining_files = all_files

            selected_files = remaining_files[:batch_size + 1]
            has_more = len(selected_files) > batch_size
            batch_files = selected_files[:batch_size]

            if batch_files:
                last_file = batch_files[-1]
                last_checked_at = self._timestamp_to_iso(last_file["modifiedTime"])
                last_file_path = last_file["remotePath"]
            elif cursor is not None:
                last_checked_at = cursor["lastCheckedAt"]
                last_file_path = cursor["lastFilePath"]
            else:
                last_checked_at = self._timestamp_to_iso(
                    datetime.now(timezone.utc).timestamp()
                )
                last_file_path = None

            cursor_data = {
                "lastCheckedAt": last_checked_at,
                "lastFilePath": last_file_path,
                "hasMore": has_more,
            }

            logger.info(
                "SFTP scan completed. Total files: %s, batch files: %s, hasMore: %s",
                len(all_files), len(batch_files), has_more,
            )

            return self._build_response(
                files=batch_files,
                cursor_data=cursor_data,
                status="SUCCESS",
                status_code=200,
                reason="SFTP metadata scanned successfully.",
                total_files_scanned=len(all_files),
                remaining_files=len(remaining_files) - len(batch_files),
                batch_count=len(batch_files),
            )

        except Exception as exc:
            status_code, reason = self._get_failure_details(exc)
            logger.exception(
                "SFTP metadata scan failed. Host: %s, directory: %s, status: %s",
                host, root_path, status_code,
            )
            return self._build_response(
                files=[],
                cursor_data=cursor,
                status="FAILED",
                status_code=status_code,
                reason=reason,
                total_files_scanned=None,
                remaining_files=None,
                batch_count=0,
                scan_metadata={"batch_size": batch_size, "cursor": cursor},
            )