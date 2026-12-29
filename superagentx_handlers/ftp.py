from __future__ import annotations
import asyncio
import base64
import errno
import hashlib
import json
import logging
import os
import posixpath
import socket
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import aioftp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)


class FTPHandler(BaseHandler):
    """Async FTP handler using aioftp for all FTP network operations.

    Note: FTP is unencrypted. Use FTPS or SFTP when credentials/data cross an
    untrusted network. aioftp uses passive data connections.
    """

    CONNECTION_TIMEOUT = 30
    BLOCK_SIZE = 64 * 1024

    def __init__(
        self,
        host: str | None = None,
        username: str | None = None,
        password: str | None = None,
        port: int = 21,
        protocol: str = "ftp",
        remote_directory: str | None = None,
        local_path: str | None = None,
        passive: bool = True,
        encoding: str = "utf-8",
        timeout: int = CONNECTION_TIMEOUT,
        query: dict[str, Any] | None = None,
        master_key: str | None = None,
        **kwargs,
    ):
        super().__init__(**kwargs)

        self.query_context: dict[str, Any] = {}
        self.query_cursor_data: dict[str, Any] | None = None
        self.original_credentials: str | None = None
        self.original_context_data: str | None = None
        self._master_key = (
            master_key
            or os.getenv("OAUTH_TOKEN_ENC_KEY")
            or os.getenv("CREDENTIAL_MASTER_KEY")
        )

        # Preserve plaintext constructor usage. If a query is supplied, its
        # decrypted credentials take precedence over constructor credentials.
        initial_config = {
            "host": host,
            "username": username,
            "password": password,
            "port": port,
            "protocol": protocol,
            "remote_directory": remote_directory,
            "local_path": local_path,
            "passive": passive,
            "encoding": encoding,
            "timeout": timeout,
        }
        if query is not None:
            initial_config.update(self._credentials_from_query(query))
            job_info = query.get("jobInfo") or {}
            self.query_cursor_data = job_info.get("cursorData")

        self.config = self._validate_and_build_config(initial_config)

    @staticmethod
    def _validate_and_build_config(config: dict[str, Any]) -> dict[str, Any]:
        protocol = config.get("protocol", "ftp")
        host = config.get("host")
        username = config.get("username")
        password = config.get("password")

        if not isinstance(protocol, str) or protocol.lower() != "ftp":
            raise ValueError("Only FTP protocol is supported")
        if host is not None and (not isinstance(host, str) or not host.strip()):
            raise ValueError("FTP host must be a non-empty string")
        if username is not None and (
            not isinstance(username, str) or not username.strip()
        ):
            raise ValueError("FTP username must be a non-empty string")
        if password is not None and (
            not isinstance(password, str) or not password
        ):
            raise ValueError("FTP password must be a non-empty string")

        try:
            port = int(config.get("port", 21))
            timeout = int(config.get("timeout", FTPHandler.CONNECTION_TIMEOUT))
        except (TypeError, ValueError) as exc:
            raise ValueError("FTP port and timeout must be valid integers") from exc

        if not 1 <= port <= 65535:
            raise ValueError("FTP port must be between 1 and 65535")
        if timeout <= 0:
            raise ValueError("FTP timeout must be greater than zero")

        encoding = config.get("encoding", "utf-8")
        if not isinstance(encoding, str) or not encoding.strip():
            raise ValueError("FTP encoding must be a non-empty string")

        return {
            "protocol": "ftp",
            "host": host.strip() if isinstance(host, str) else None,
            "port": port,
            "username": username.strip() if isinstance(username, str) else None,
            "password": password,
            "authentication_type": "password",
            "remote_directory": config.get("remote_directory"),
            "local_path": config.get("local_path"),
            "passive": bool(config.get("passive", True)),
            "encoding": encoding,
            "timeout": timeout,
        }

    @classmethod
    def _decrypt_credentials(
        cls,
        encrypted_data: str,
        salt: str,
        master_key: str,
    ) -> dict[str, Any]:
        """Decrypt credentials using CredentialEncryption-compatible AES-GCM."""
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

        kdf = hashlib.pbkdf2_hmac(
            "sha256",
            master_key.encode("utf-8"),
            salt_bytes,
            600_000,
            dklen=32,
        )
        plaintext = AESGCM(kdf).decrypt(
            combined[:12],
            combined[12:],
            None,
        )
        credentials = json.loads(plaintext.decode("utf-8"))
        if not isinstance(credentials, dict):
            raise ValueError("Decrypted credentials must be a dictionary")
        return credentials

    def _credentials_from_query(self, query: dict[str, Any]) -> dict[str, Any]:
        """Decrypt Control Tower query credentials and map them to FTP config."""
        if not isinstance(query, dict):
            raise ValueError("query must be a dictionary")

        self.original_credentials = query.get("credentials")
        self.original_context_data = query.get("contextData")

        encrypted_credentials = self.original_credentials
        context_data = self.original_context_data
        decrypted = self._decrypt_credentials(
            encrypted_data=encrypted_credentials,
            salt=context_data,
            master_key=self._master_key,
        )

        self.query_context = {
            key: query.get(key)
            for key in (
                "accountId", "userId", "locationId", "clientId",
                "jobId", "jobState", "controlUrl", "apiToken",
            )
            if key in query
        }

        # Accept the credential field names emitted by the encryption service.
        return {
            "protocol": decrypted.get("protocol", "ftp"),
            "host": decrypted.get("host"),
            "port": decrypted.get("port", 21),
            "username": decrypted.get("username"),
            "password": decrypted.get("password"),
            "remote_directory": decrypted.get(
                "remoteDirectory", decrypted.get("remote_directory")
            ),
            "local_path": decrypted.get("localPath", decrypted.get("local_path")),
            "passive": decrypted.get("passive", True),
            "encoding": decrypted.get("encoding", "utf-8"),
            "timeout": decrypted.get("timeout", self.CONNECTION_TIMEOUT),
        }

    def _apply_query_credentials(self, query: dict[str, Any]) -> None:
        """Apply decrypted query credentials for this operation."""
        query_config = self._credentials_from_query(query)
        merged = {
            **self.config,
            **query_config,
        }
        self.config = self._validate_and_build_config(merged)

    # ---------------------------------------------------------
    # CONNECTION
    # ---------------------------------------------------------

    async def _connect(self) -> aioftp.Client:
        """Create and authenticate an asynchronous FTP connection."""
        if not self.config.get("host"):
            raise ValueError("FTP host is required")
        if not self.config.get("username"):
            raise ValueError("FTP username is required")
        if not self.config.get("password"):
            raise ValueError("FTP password is required")
        if not self.config.get("passive", True):
            raise ValueError(
                "Only passive FTP mode is supported by this aioftp handler"
            )

        ftp = aioftp.Client(
            socket_timeout=self.config["timeout"],
            connection_timeout=self.config["timeout"],
            path_timeout=self.config["timeout"],
            encoding=self.config["encoding"],
        )
        try:
            await ftp.connect(self.config["host"], self.config["port"])
            await ftp.login(
                user=self.config["username"],
                password=self.config["password"],
            )
            logger.info(
                "FTP connected. Host: %s, port: %s, passive: %s",
                self.config["host"],
                self.config["port"],
                self.config["passive"],
            )
            return ftp
        except Exception:
            try:
                await ftp.quit()
            except Exception:
                pass
            finally:
                ftp.close()
            logger.exception(
                "Failed to establish FTP connection. Host: %s",
                self.config["host"],
            )
            raise

    @staticmethod
    async def _close_connection(ftp: aioftp.Client | None) -> None:
        if ftp is None:
            return
        try:
            await ftp.quit()
        except Exception:
            try:
                await ftp.command("QUIT", expected_codes=("2xx",))
            except Exception:
                logger.debug(
                    "FTP connection already closed or QUIT failed",
                    exc_info=True,
                )
        finally:
            ftp.close()

    # ---------------------------------------------------------
    # PATH HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _normalize_remote_path(remote_path: str) -> str:
        if not isinstance(remote_path, str) or not remote_path.strip():
            raise ValueError("Remote path cannot be empty")
        normalized = posixpath.normpath(remote_path.strip())
        if normalized == ".." or normalized.startswith("../"):
            raise ValueError("Parent directory traversal is not allowed")
        return normalized

    def _resolve_remote_directory(self, remote_path: str | None) -> str:
        path = remote_path or self.config["remote_directory"] or "."
        return self._normalize_remote_path(path)

    @classmethod
    async def _ensure_remote_directory(
        cls,
        ftp: aioftp.Client,
        remote_path: str,
    ) -> None:
        """Create a remote directory and all missing parents, idempotently."""
        normalized = cls._normalize_remote_path(remote_path)
        if normalized in (".", "/"):
            return

        # Preserve the old handler's behavior: an already-existing directory
        # is success, not an error.
        try:
            if await ftp.is_dir(normalized):
                return
        except aioftp.StatusCodeError:
            pass

        await ftp.make_directory(normalized, parents=True)

    @staticmethod
    def _is_within_root(remote_path: str, root_path: str) -> bool:
        root = posixpath.normpath(root_path)
        candidate = posixpath.normpath(remote_path)
        # commonpath() returns "" for a "." root, so handle it separately.
        if root == ".":
            return (
                not candidate.startswith("/")
                and candidate != ".."
                and not candidate.startswith("../")
            )
        try:
            return posixpath.commonpath((root, candidate)) == root
        except ValueError:
            return False

    @staticmethod
    def _resolve_listed_path(path: PurePosixPath | str, root_path: str) -> str:
        """Convert aioftp's returned path into a normalized path under root."""
        raw_path = str(path)
        normalized_root = posixpath.normpath(root_path)
        if raw_path.startswith("/"):
            return posixpath.normpath(raw_path)

        # aioftp may return a path relative to the supplied listing root,
        # or a relative path that already includes that root. Avoid joining
        # the root twice in the latter case.
        relative_root = normalized_root.lstrip("/")
        normalized_raw = posixpath.normpath(raw_path)
        if relative_root and (
            normalized_raw == relative_root
            or normalized_raw.startswith(relative_root.rstrip("/") + "/")
        ):
            if normalized_root.startswith("/"):
                return posixpath.normpath("/" + normalized_raw)
            return normalized_raw

        return posixpath.normpath(posixpath.join(normalized_root, normalized_raw))

    # ---------------------------------------------------------
    # LISTING / METADATA HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _safe_int(value: Any, default: int = 0) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _parse_list_entry(line: str) -> tuple[str, str] | None:
        """Parse a common Unix FTP LIST line (kept for compatibility/tests).

        aioftp performs LIST parsing internally; this helper remains available
        because the previous handler exposed it as a class utility.
        """
        parts = line.split(maxsplit=8)
        if len(parts) < 9:
            return None
        mode, name = parts[0], parts[8]
        if name in (".", ".."):
            return None
        if mode.startswith("d"):
            return "dir", name
        if mode.startswith("-"):
            return "file", name
        if mode.startswith("l"):
            return "symlink", name
        return None

    @staticmethod
    def _parse_ftp_modify(value: str | None) -> float:
        """Parse UTC MLSD/MLST timestamp into Unix seconds."""
        if not value:
            return 0.0
        raw = str(value).split(".", 1)[0]
        try:
            parsed = datetime.strptime(raw, "%Y%m%d%H%M%S")
            return parsed.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            # aioftp LIST fallback can expose a UnixListInfo datetime value.
            try:
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.timestamp()
            except ValueError:
                logger.debug("Unrecognized FTP timestamp: %s", value)
                return 0.0

    @classmethod
    def _entry_metadata(
        cls,
        remote_path: str,
        info: dict[str, Any],
    ) -> dict[str, Any]:
        modify = info.get("modify") or info.get("modifiedTime")
        if isinstance(modify, (int, float)):
            modified_time = float(modify)
        elif isinstance(modify, datetime):
            dt = modify if modify.tzinfo else modify.replace(tzinfo=timezone.utc)
            modified_time = dt.timestamp()
        else:
            modified_time = cls._parse_ftp_modify(modify)

        return {
            "name": posixpath.basename(remote_path.rstrip("/")),
            "path": remote_path,
            "type": str(info.get("type") or "unknown").lower(),
            "size": cls._safe_int(info.get("size")),
            "modifiedTime": modified_time,
        }

    async def _list_directory_entries(
        self,
        ftp: aioftp.Client,
        remote_path: str,
    ) -> list[dict[str, Any]]:
        """List entries and positively identify files/directories.

        aioftp handles MLSD/LIST negotiation. When a server's LIST response
        does not expose an entry type, probe it with CWD/is_dir and STAT rather
        than treating every non-directory as a file (the old handler's safety
        rule).
        """
        remote_path = self._normalize_remote_path(remote_path)
        entries: list[dict[str, Any]] = []

        async for listed_path, info in ftp.list(remote_path):
            entry_path = self._resolve_listed_path(listed_path, remote_path)
            if entry_path in (remote_path, posixpath.join(remote_path, ".")):
                continue
            if not self._is_within_root(entry_path, remote_path):
                logger.warning("Skipping unexpected FTP listing path: %s", entry_path)
                continue

            name = posixpath.basename(entry_path.rstrip("/"))
            if not name or name in (".", ".."):
                continue

            entry_type = str(info.get("type") or "unknown").lower()
            if entry_type in ("cdir", "pdir", "slink", "symlink"):
                continue

            # Normalize common LIST parser variants.
            if entry_type in ("dir", "directory"):
                entry_type = "dir"
            elif entry_type in ("file", "regular"):
                entry_type = "file"
            else:
                # LIST output can omit type information. CWD success proves
                # directory; otherwise STAT must positively report a file.
                try:
                    if await ftp.is_dir(entry_path):
                        entry_type = "dir"
                    else:
                        stat_info = await ftp.stat(entry_path)
                        stat_type = str(stat_info.get("type") or "").lower()
                        if stat_type in ("file", "regular"):
                            info = {**info, **stat_info}
                            entry_type = "file"
                        elif stat_type in ("dir", "directory"):
                            info = {**info, **stat_info}
                            entry_type = "dir"
                        else:
                            logger.debug(
                                "Skipping FTP entry with unknown type: %s",
                                entry_path,
                            )
                            continue
                except (
                    aioftp.StatusCodeError,
                    FileNotFoundError,
                    PermissionError,
                    OSError,
                ):
                    logger.debug(
                        "Skipping FTP entry with unknown type: %s",
                        entry_path,
                        exc_info=True,
                    )
                    continue

            entries.append(
                self._entry_metadata(
                    entry_path,
                    {**info, "type": entry_type},
                )
            )

        # LIST fallback drops seconds (and the time, for old files). Ask MDTM
        # for the exact value. This runs after the listing has finished, because
        # the control connection is busy while LIST/MLSD is being read.
        for entry in entries:
            if entry["type"] != "file" or entry["modifiedTime"] % 60 != 0:
                continue
            try:
                _, lines = await ftp.command(f"MDTM {entry['path']}", "213")
            except aioftp.StatusCodeError:
                continue
            exact_time = self._parse_ftp_modify(lines[-1].strip())
            if exact_time:
                entry["modifiedTime"] = exact_time

        return entries

    # ---------------------------------------------------------
    # LIST FILES
    # ---------------------------------------------------------

    @tool
    async def list_files(self, remote_path: str | None = None):
        """List files and directories in a remote FTP directory."""
        remote_path = self._resolve_remote_directory(remote_path)
        ftp = None
        try:
            ftp = await self._connect()
            entries = await self._list_directory_entries(ftp, remote_path)
            return {
                "status": "success",
                "path": remote_path,
                "files": [
                    {
                        "name": item["name"],
                        "size": item["size"],
                        "modifiedTime": item["modifiedTime"],
                        "isDirectory": item["type"] in ("dir", "directory"),
                    }
                    for item in entries
                ],
            }
        except Exception as exc:
            logger.exception("Error listing FTP files")
            _, reason = self._get_failure_details(exc)
            return {"status": "failed", "error": reason}
        finally:
            await self._close_connection(ftp)

    # ---------------------------------------------------------
    # DOWNLOAD FILE
    # ---------------------------------------------------------

    @tool
    async def download_file(
        self,
        remote_path: str,
        local_path: str | None = None,
    ):
        """Download one remote FTP file asynchronously."""
        remote_path = self._normalize_remote_path(remote_path)
        destination = local_path or self.config["local_path"]
        if not destination:
            raise ValueError("local_path must be provided for downloading")

        ftp = None
        try:
            ftp = await self._connect()
            local_file = Path(destination)
            await asyncio.to_thread(
                local_file.parent.mkdir,
                parents=True,
                exist_ok=True,
            )
            await ftp.download(
                remote_path,
                local_file,
                write_into=True,
                block_size=self.BLOCK_SIZE,
            )
            return {
                "status": "success",
                "remoteFile": remote_path,
                "localFile": str(local_file),
            }
        except Exception as exc:
            logger.exception("Error downloading FTP file")
            _, reason = self._get_failure_details(exc)
            return {"status": "failed", "error": reason}
        finally:
            await self._close_connection(ftp)

    # ---------------------------------------------------------
    # UPLOAD FILES
    # ---------------------------------------------------------

    @tool
    async def upload_file(
        self,
        local_path: str,
        remote_path: str | None = None,
    ):
        """Upload regular files from a local directory (non-recursive)."""
        remote_path = remote_path or self.config["remote_directory"]
        if not remote_path:
            raise ValueError("remote_path must be provided for uploading")
        remote_path = self._normalize_remote_path(remote_path)

        local_directory = Path(local_path)
        if not await asyncio.to_thread(local_directory.is_dir):
            raise ValueError("Local path is not a directory")

        ftp = None
        try:
            ftp = await self._connect()
            await self._ensure_remote_directory(ftp, remote_path)
            uploaded_files: list[str] = []

            local_entries = await asyncio.to_thread(
                lambda: list(local_directory.iterdir())
            )
            for entry in local_entries:
                if not await asyncio.to_thread(entry.is_file):
                    continue
                remote_file = posixpath.join(remote_path, entry.name)
                await ftp.upload(
                    entry,
                    remote_file,
                    write_into=True,
                    block_size=self.BLOCK_SIZE,
                )
                uploaded_files.append(remote_file)

            return {
                "status": "success",
                "uploadedCount": len(uploaded_files),
                "uploadedFiles": uploaded_files,
            }
        except Exception as exc:
            logger.exception("Error uploading FTP files")
            _, reason = self._get_failure_details(exc)
            return {"status": "failed", "error": reason}
        finally:
            await self._close_connection(ftp)

    # ---------------------------------------------------------
    # DELETE FILE
    # ---------------------------------------------------------

    @tool
    async def delete_file(self, remote_path: str):
        """Delete one remote FTP file."""
        remote_path = self._normalize_remote_path(remote_path)
        ftp = None
        try:
            ftp = await self._connect()
            await ftp.remove_file(remote_path)
            return {"status": "success", "deletedFile": remote_path}
        except Exception as exc:
            logger.exception("Error deleting FTP file")
            _, reason = self._get_failure_details(exc)
            return {"status": "failed", "error": reason}
        finally:
            await self._close_connection(ftp)

    # ---------------------------------------------------------
    # CREATE DIRECTORY
    # ---------------------------------------------------------

    @tool
    async def create_directory(self, remote_path: str):
        """Create a remote FTP directory, including missing parents."""
        remote_path = self._normalize_remote_path(remote_path)
        ftp = None
        try:
            ftp = await self._connect()
            await self._ensure_remote_directory(ftp, remote_path)
            return {"status": "success", "directoryCreated": remote_path}
        except Exception as exc:
            logger.exception("Error creating FTP directory")
            _, reason = self._get_failure_details(exc)
            return {"status": "failed", "error": reason}
        finally:
            await self._close_connection(ftp)

    # ---------------------------------------------------------
    # GET FILE INFO
    # ---------------------------------------------------------

    @tool
    async def get_file_info(self, remote_path: str):
        """Get metadata for one FTP file or directory, with listing/STAT fallback."""
        remote_path = self._normalize_remote_path(remote_path)
        ftp = None
        try:
            ftp = await self._connect()
            parent = posixpath.dirname(remote_path) or "."
            target_name = posixpath.basename(remote_path.rstrip("/"))

            # Preserve the old behavior of checking the parent listing first.
            entries = await self._list_directory_entries(ftp, parent)
            match = next(
                (item for item in entries
                 if item["name"] == target_name or item["path"] == remote_path),
                None,
            )
            if match is not None:
                return {
                    "status": "success",
                    "file": remote_path,
                    "size": match["size"],
                    "modifiedTime": match["modifiedTime"],
                    "isDirectory": match["type"] in ("dir", "directory"),
                }

            # Fallback for FTP servers whose LIST/MLSD omits the target.
            is_directory = False
            size = 0
            modified_time = 0.0
            try:
                is_directory = await ftp.is_dir(remote_path)
            except aioftp.StatusCodeError:
                is_directory = False

            try:
                stat_info = await ftp.stat(remote_path)
                size = self._safe_int(stat_info.get("size"), 0)
                modified_time = self._entry_metadata(
                    remote_path,
                    stat_info,
                )["modifiedTime"]
                stat_type = str(stat_info.get("type") or "").lower()
                if stat_type in ("dir", "directory"):
                    is_directory = True
            except (aioftp.StatusCodeError, FileNotFoundError, PermissionError):
                # Keep the directory probe result; a file without STAT support
                # cannot be safely claimed to exist.
                pass

            if not is_directory and size == 0 and modified_time == 0:
                raise FileNotFoundError(remote_path)

            return {
                "status": "success",
                "file": remote_path,
                "size": size,
                "modifiedTime": modified_time,
                "isDirectory": is_directory,
            }
        except Exception as exc:
            logger.exception("Error getting FTP file information")
            _, reason = self._get_failure_details(exc)
            return {"status": "failed", "error": reason}
        finally:
            await self._close_connection(ftp)

    # ---------------------------------------------------------
    # METADATA DISCOVERY
    # ---------------------------------------------------------

    @staticmethod
    def _get_file_metadata(
        remote_path: str,
        file_attr: dict[str, Any],
    ) -> dict[str, Any]:
        """Return metadata in the same shape as the existing SFTPHandler."""
        return {
            "filename": posixpath.basename(remote_path),
            "remotePath": remote_path,
            "size": file_attr.get("size", 0),
            "modifiedTime": file_attr.get("modifiedTime", 0.0),
        }

    async def _scan_directory(
        self,
        ftp: aioftp.Client,
        root_path: str,
    ) -> list[dict[str, Any]]:
        """Recursively scan confirmed regular files under the configured root.

        This deliberately retains the previous breadth-first traversal and
        visited-directory guard instead of relying on server recursive LIST
        behavior, which varies between FTP implementations.
        """
        root_path = self._normalize_remote_path(root_path)

        try:
            # "." and "/" always exist. is_dir() cannot find them on LIST-only
            # servers because it searches the parent listing.
            if root_path not in (".", "/") and not await ftp.is_dir(root_path):
                raise FileNotFoundError(
                    "The requested remote path was not found or is not a directory."
                )
        except aioftp.StatusCodeError as exc:
            status_code, reason = self._get_failure_details(exc)
            if status_code == 404:
                raise FileNotFoundError("The requested remote path was not found.") from exc
            raise

        files: list[dict[str, Any]] = []
        directories = [root_path]
        visited_directories: set[str] = set()

        while directories:
            current_path = posixpath.normpath(directories.pop())
            if current_path in visited_directories:
                continue
            if not self._is_within_root(current_path, root_path):
                logger.warning(
                    "Skipping directory outside configured FTP root: %s",
                    current_path,
                )
                continue

            visited_directories.add(current_path)
            logger.debug("Scanning remote FTP directory: %s", current_path)
            entries = await self._list_directory_entries(ftp, current_path)

            for entry in entries:
                if entry["name"] in (".", ".."):
                    continue
                remote_path = posixpath.normpath(
                    posixpath.join(current_path, entry["name"])
                )
                if not self._is_within_root(remote_path, root_path):
                    logger.warning(
                        "Skipping FTP entry outside configured root: %s",
                        remote_path,
                    )
                    continue

                entry_type = (entry.get("type") or "").lower()
                if entry_type in ("dir", "directory"):
                    if remote_path not in visited_directories:
                        directories.append(remote_path)
                elif entry_type == "file":
                    files.append(self._get_file_metadata(remote_path, entry))
                # Symlinks, special entries and unknown types remain excluded.

        return files

    # ---------------------------------------------------------
    # TIMESTAMP HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp_to_iso(timestamp: float) -> str:
        return (
            datetime.fromtimestamp(timestamp, tz=timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _iso_to_timestamp(value: str) -> float:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("cursor.lastCheckedAt must be a valid ISO timestamp")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(
                "cursor.lastCheckedAt must be a valid ISO-8601 timestamp"
            ) from exc
        if parsed.tzinfo is None:
            raise ValueError("cursor.lastCheckedAt must include a timezone")
        return parsed.timestamp()

    # ---------------------------------------------------------
    # CURSOR VALIDATION
    # ---------------------------------------------------------

    @classmethod
    def _validate_cursor(
        cls,
        cursor: dict[str, Any] | None,
    ) -> tuple[float, str | None] | None:
        """Validate Controller cursor data.

        None means the first run and triggers a full scan. Once an object is
        supplied, both keys must exist; lastFilePath may explicitly be null.
        """
        if cursor is None:
            return None
        if not isinstance(cursor, dict):
            raise ValueError("cursorData must be a dictionary or null")
        if "lastCheckedAt" not in cursor or "lastFilePath" not in cursor:
            raise ValueError(
                "cursorData must contain both lastCheckedAt and lastFilePath"
            )

        timestamp = cls._iso_to_timestamp(cursor["lastCheckedAt"])
        last_file_path = cursor["lastFilePath"]
        if last_file_path is not None and not isinstance(last_file_path, str):
            raise ValueError("cursorData.lastFilePath must be a string or null")
        return timestamp, last_file_path

    # ---------------------------------------------------------
    # FAILURE DETAILS
    # ---------------------------------------------------------

    @staticmethod
    def _get_failure_details(exc: Exception) -> tuple[int, str]:
        """Map FTP/network failures to the existing status-code convention."""

        if isinstance(exc, aioftp.StatusCodeError):
            received = getattr(exc, "received_codes", ())
            code = str(received[0]) if received else ""
            message = " ".join(getattr(exc, "info", [])).lower() or str(exc).lower()

            if code.startswith("530"):
                return 401, "FTP authentication failed."

            if any(term in message for term in (
                    "no such file", "not found", "does not exist", "unavailable"
            )):
                return 404, "The requested remote path was not found."

            if code.startswith("550"):
                return 403, "Permission denied for the requested FTP operation."

            if code.startswith("4"):
                return 502, "FTP server temporarily rejected the operation."

            return 502, "FTP server rejected the operation."

        if isinstance(exc, PermissionError):
            return 403, "Permission denied for the requested FTP operation."

        if isinstance(exc, FileNotFoundError):
            return 404, "The requested remote path was not found."

        # Treat connection/operation timeout as access denied.
        if isinstance(exc, (asyncio.TimeoutError, socket.timeout, TimeoutError)):
            return (
                403,
                "FTP access denied: connection timed out. Client IP may not be allowed.",
            )

        if isinstance(exc, OSError):
            if exc.errno in (errno.EACCES, errno.EPERM):
                return 403, "Permission denied for the requested FTP operation."

            if exc.errno == errno.ENOENT:
                return 404, "The requested remote path was not found."

            if exc.errno == errno.ETIMEDOUT:
                return (
                403,
                "FTP access denied: connection timed out. Client IP may not be allowed.",
            )

            if exc.errno in (
                    errno.ECONNREFUSED,
                    errno.EHOSTUNREACH,
                    errno.ENETUNREACH,
            ):
                return 403, "FTP connection or network operation failed."

        if isinstance(exc, (ValueError, TypeError)):
            return 400, str(exc)

        return 500, "Unexpected error while processing the FTP operation."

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
        """Build the standard FTP metadata scan response."""

        response: dict[str, Any] = {
            "provider": "FTP",
            "agentStatus": {
                "status": status,
                "statusCode": status_code,
                "reason": reason,
            },
            "cursorData": cursor_data,
        }

        # SUCCESS response
        if status == "SUCCESS":
            response.update({
                "credentials": self.original_credentials,
                "contextData": self.original_context_data,
                "providerConfig": {
                    "remoteDirectory": self.config.get("remote_directory"),
                    "localPath": self.config.get("local_path"),
                },
                "total_files_scanned": total_files_scanned,
                "remaining_files": remaining_files,
                "batch_count": batch_count,
                "files": files,
            })

        # 403 response - preserve encrypted credentials and scan metadata
        elif status == "FAILED" and status_code == 403:
            response.update({
                "credentials": self.original_credentials,
                "contextData": self.original_context_data,
                "total_files_scanned": total_files_scanned,
                "remaining_files": remaining_files,
                "batch_count": batch_count,
                "files": files,
                "scanMetaData": scan_metadata,
            })

        # Other failures - minimal response only
        return response

    # ---------------------------------------------------------
    # SCAN FTP METADATA
    # ---------------------------------------------------------

    @tool
    async def scan_metadata(
        self,
        batch_size: int = 100,
        cursor: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
    ):
        """Recursively scan FTP files and return one cursor-based batch.

        Query carries encrypted credentials and jobInfo.cursorData.
        """
        if query is not None:

            if not isinstance(query, dict):
                return self._build_response(
                    files=[],
                    cursor_data=cursor,
                    status="FAILED",
                    status_code=400,
                    reason="Query must be a dictionary.",
                    total_files_scanned=None,
                    remaining_files=None,
                    batch_count=0,
                    scan_metadata={
                        "batch_size": batch_size,
                        "cursor": cursor,
                    },
                )

            self.original_credentials = query.get("credentials")
            self.original_context_data = query.get("contextData")

            try:
                # PBKDF2 is CPU-bound; keep it off the event loop.
                query_config = await asyncio.to_thread(
                    self._credentials_from_query,
                    query
                )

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
                        "apiToken"
                    )
                    if key in query
                }

                self.config = self._validate_and_build_config({
                    **self.config,
                    **query_config,
                })

            except Exception as exc:
                status_code, reason = self._get_failure_details(exc)

                incoming_cursor = cursor
                if incoming_cursor is None and isinstance(query, dict):
                    job_info = query.get("jobInfo")
                    if isinstance(job_info, dict):
                        incoming_cursor = job_info.get("cursorData")

                return self._build_response(
                    files=[],
                    cursor_data=incoming_cursor,
                    status="FAILED",
                    status_code=status_code,
                    reason=reason,
                    total_files_scanned=None,
                    remaining_files=None,
                    batch_count=0,
                    scan_metadata={
                        "batch_size": batch_size,
                        "cursor": incoming_cursor
                    } if status_code == 403 else None,
                )

            if cursor is None:
                job_info = query.get("jobInfo") or {}
                if isinstance(job_info, dict):
                    cursor = job_info.get("cursorData")
                self.query_cursor_data = cursor

        elif cursor is None:
            cursor = self.query_cursor_data

        # An empty dict means "no cursor yet", the same as null (first run).
        if cursor == {}:
            cursor = None

        # Keep the resolved input cursor for empty-scan handling and failures.
        incoming_cursor = cursor

        root_path = self.config["remote_directory"]
        host = self.config["host"]
        ftp = None
        try:
            if not isinstance(root_path, str) or not root_path.strip():
                raise ValueError("remote_directory must be configured in FTPHandler")
            if not isinstance(batch_size, int) or isinstance(batch_size, bool):
                raise ValueError("batch_size must be an integer")
            if batch_size <= 0:
                raise ValueError("batch_size must be greater than zero")

            cursor_key = self._validate_cursor(cursor)
            root_path = self._normalize_remote_path(root_path)
            ftp = await self._connect()
            all_files = await self._scan_directory(ftp, root_path)
            all_files.sort(key=lambda item: (item["modifiedTime"], item["remotePath"]))

            if cursor_key is not None:
                cursor_timestamp, cursor_path = cursor_key
                if cursor_path is None:
                    remaining_files = [
                        f
                        for f in all_files
                        if f["modifiedTime"] > cursor_timestamp
                    ]
                else:
                    remaining_files = [
                        f
                        for f in all_files
                        if (f["modifiedTime"], f["remotePath"])
                        > (cursor_timestamp, cursor_path)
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
            elif incoming_cursor is not None:
                last_checked_at = incoming_cursor["lastCheckedAt"]
                last_file_path = incoming_cursor["lastFilePath"]
            else:
                last_checked_at = self._timestamp_to_iso(datetime.now(timezone.utc).timestamp())
                last_file_path = None

            cursor_data = {
                "lastCheckedAt": last_checked_at,
                "lastFilePath": last_file_path,
                "hasMore": has_more,
            }
            logger.info(
                "FTP scan completed. Total files: %s, batch files: %s, hasMore: %s",
                len(all_files),
                len(batch_files),
                has_more,
            )
            return self._build_response(
                files=batch_files,
                cursor_data=cursor_data,
                status="SUCCESS",
                status_code=200,
                reason="FTP metadata scanned successfully.",
                total_files_scanned=len(all_files),
                remaining_files=len(remaining_files) - len(batch_files),
                batch_count=len(batch_files),
            )
        except Exception as exc:
            status_code, reason = self._get_failure_details(exc)
            logger.exception(
                "FTP metadata scan failed. Host: %s, directory: %s, status: %s",
                host,
                root_path,
                status_code,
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
        finally:
            await self._close_connection(ftp)