import asyncio
import base64
import errno
import ftplib
import hashlib
import json
import logging
import os
import posixpath
import socket
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pathlib import Path
from typing import Any

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

logger = logging.getLogger(__name__)


class FTPHandler(BaseHandler):
    """Asynchronous FTP handler with common file operations and metadata scan.

    FTP is unencrypted. Use FTPS or SFTP when credentials/data cross an
    untrusted network. Blocking ftplib operations execute in a worker thread.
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
        self._master_key = master_key or os.getenv("OAUTH_TOKEN_ENC_KEY") or os.getenv("CREDENTIAL_MASTER_KEY")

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

        encrypted_credentials = query.get("credentials")
        context_data = query.get("contextData")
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
    # ASYNC EXECUTOR
    # ---------------------------------------------------------

    @staticmethod
    async def sync_to_async(func):
        """Execute blocking FTP operations in a separate thread."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, func)

    # ---------------------------------------------------------
    # CREDENTIALS
    # ---------------------------------------------------------

    def _get_connection_credentials(self) -> dict[str, Any]:
        """Return credentials for JobCustomHandler encryption.

        Do not log this dictionary: it contains the FTP password.
        """
        return {
            "protocol": self.config["protocol"],
            "host": self.config["host"],
            "port": self.config["port"],
            "username": self.config["username"],
            "authenticationType": self.config["authentication_type"],
            "password": self.config["password"],
            "remoteDirectory": self.config["remote_directory"],
            "localPath": self.config["local_path"],
            "passive": self.config["passive"],
        }

    # ---------------------------------------------------------
    # CONNECTION
    # ---------------------------------------------------------

    def _connect(self) -> ftplib.FTP:
        """Connect, authenticate, and enable configured passive mode."""
        if not self.config.get("host"):
            raise ValueError("FTP host is required")
        if not self.config.get("username"):
            raise ValueError("FTP username is required")
        if not self.config.get("password"):
            raise ValueError("FTP password is required")

        ftp = ftplib.FTP(encoding=self.config["encoding"])
        try:
            ftp.connect(
                self.config["host"],
                self.config["port"],
                timeout=self.config["timeout"],
            )
            ftp.login(
                user=self.config["username"],
                passwd=self.config["password"],
            )
            ftp.set_pasv(self.config["passive"])
            logger.info(
                "FTP connected. Host: %s, port: %s, passive: %s",
                self.config["host"],
                self.config["port"],
                self.config["passive"],
            )
            return ftp
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass
            logger.exception(
                "Failed to establish FTP connection. Host: %s",
                self.config["host"],
            )
            raise

    @staticmethod
    def _close_connection(ftp: ftplib.FTP | None) -> None:
        """Close FTP connection safely."""
        if ftp is None:
            return
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                logger.warning("Failed to close FTP connection")

    # ---------------------------------------------------------
    # PATH AND DIRECTORY HELPERS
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
    def _ensure_remote_directory(cls, ftp: ftplib.FTP, remote_path: str) -> None:
        """Create a remote directory and missing parent directories."""
        normalized = cls._normalize_remote_path(remote_path)
        if normalized in (".", "/"):
            return

        original_directory = ftp.pwd()
        absolute = normalized.startswith("/")
        current = "/" if absolute else original_directory

        try:
            for folder in normalized.strip("/").split("/"):
                if not folder or folder == ".":
                    continue
                if folder == "..":
                    raise ValueError(
                        "Parent directory traversal is not allowed"
                    )

                current = posixpath.join(current, folder)
                try:
                    ftp.cwd(current)
                except ftplib.error_perm:
                    try:
                        ftp.mkd(current)
                    except ftplib.error_perm:
                        # Verify whether the directory already exists.
                        ftp.cwd(current)
        finally:
            try:
                ftp.cwd(original_directory)
            except Exception:
                pass

    @staticmethod
    def _is_within_root(remote_path: str, root_path: str) -> bool:
        """Return whether a normalized remote path stays inside the scan root."""
        root = posixpath.normpath(root_path)
        candidate = posixpath.normpath(remote_path)
        try:
            return posixpath.commonpath((root, candidate)) == root
        except ValueError:
            return False

    # ---------------------------------------------------------
    # FTP LISTING / MLSD HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _safe_int(value: Any, default: int = 0) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _parse_ftp_modify(value: str | None) -> float:
        """Parse UTC MLSD/MDTM timestamp into Unix seconds."""
        if not value:
            return 0.0
        raw = value.split(".", 1)[0]
        try:
            parsed = datetime.strptime(raw, "%Y%m%d%H%M%S")
            return parsed.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            logger.debug("Unrecognized FTP timestamp: %s", value)
            return 0.0

    @staticmethod
    def _parse_list_entry(line: str) -> tuple[str, str] | None:
        """Parse common Unix-style FTP LIST lines into (type, name)."""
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

    def _list_directory_entries(
        self,
        ftp: ftplib.FTP,
        remote_path: str,
    ) -> list[dict[str, Any]]:
        """List entries using MLSD, then LIST/NLST without guessing file types.

        A failed CWD is not evidence that an entry is a regular file. If LIST
        cannot identify its type, SIZE must succeed before it is called a file.
        """
        remote_path = self._normalize_remote_path(remote_path)

        # Prefer structured MLSD facts, including the server-reported type.
        try:
            entries: list[dict[str, Any]] = []
            for name, facts in ftp.mlsd(remote_path, facts=["type", "size", "modify"]):
                if name in (".", ".."):
                    continue
                entry_type = (facts.get("type") or "").lower()
                if entry_type in ("cdir", "pdir"):
                    continue
                if entry_type not in ("file", "dir", "slink", "symlink"):
                    continue
                entries.append({
                    "name": name,
                    "path": posixpath.normpath(posixpath.join(remote_path, name)),
                    "type": entry_type,
                    "size": self._safe_int(facts.get("size")),
                    "modifiedTime": self._parse_ftp_modify(facts.get("modify")),
                })
            return entries
        except (ftplib.error_perm, AttributeError, NotImplementedError):
            logger.debug("MLSD unavailable for %s; trying LIST/NLST", remote_path)

        # LIST provides type markers on common Unix FTP servers.
        listing_lines: list[str] = []
        listed_types: dict[str, str] = {}
        try:
            ftp.dir(remote_path, listing_lines.append)
            for line in listing_lines:
                parsed = self._parse_list_entry(line)
                if parsed:
                    listed_types[parsed[1]] = parsed[0]
        except ftplib.all_errors:
            logger.debug("FTP LIST unavailable for %s", remote_path)

        original_directory = ftp.pwd()
        try:
            names = ftp.nlst(remote_path)
        except ftplib.error_perm as exc:
            message = str(exc).lower()
            if "no files" in message or "empty" in message:
                return []
            raise

        entries: list[dict[str, Any]] = []
        try:
            for item in names:
                name = posixpath.basename(item.rstrip("/"))
                if not name or name in (".", ".."):
                    continue
                full_path = item if item.startswith("/") else posixpath.join(remote_path, name)
                full_path = posixpath.normpath(full_path)
                entry_type = listed_types.get(name)
                if entry_type == "symlink":
                    continue

                if entry_type is None:
                    # CWD success establishes a directory. Failure is ambiguous.
                    try:
                        ftp.cwd(full_path)
                        entry_type = "dir"
                    except ftplib.error_perm:
                        entry_type = None
                    finally:
                        try:
                            ftp.cwd(original_directory)
                        except Exception as exc:
                            raise ConnectionError(
                                "Could not restore FTP working directory while classifying entries"
                            ) from exc

                size = 0
                modified_time = 0.0
                if entry_type is None:
                    # SIZE success is positive evidence of a regular file.
                    try:
                        response = ftp.sendcmd(f"SIZE {full_path}")
                        if not response.startswith("213"):
                            continue
                        size = self._safe_int(response[3:].strip())
                        entry_type = "file"
                    except (ftplib.all_errors, ValueError):
                        logger.debug("Skipping FTP entry with unknown type: %s", full_path)
                        continue
                elif entry_type == "file":
                    try:
                        response = ftp.sendcmd(f"SIZE {full_path}")
                        if response.startswith("213"):
                            size = self._safe_int(response[3:].strip())
                    except (ftplib.all_errors, ValueError):
                        pass

                if entry_type == "file":
                    try:
                        response = ftp.sendcmd(f"MDTM {full_path}")
                        if response.startswith("213"):
                            modified_time = self._parse_ftp_modify(response[3:].strip())
                    except ftplib.all_errors:
                        pass

                entries.append({
                    "name": name,
                    "path": full_path,
                    "type": entry_type,
                    "size": size,
                    "modifiedTime": modified_time,
                })
        finally:
            try:
                ftp.cwd(original_directory)
            except Exception as exc:
                raise ConnectionError(
                    "Could not restore FTP working directory after listing"
                ) from exc
        return entries

    # ---------------------------------------------------------
    # LIST FILES
    # ---------------------------------------------------------

    @tool
    async def list_files(self, remote_path: str | None = None):
        """List files and directories in a remote FTP directory."""
        remote_path = self._resolve_remote_directory(remote_path)

        def _run():
            ftp = None
            try:
                ftp = self._connect()
                entries = self._list_directory_entries(ftp, remote_path)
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
                code, reason = self._get_failure_details(exc)
                return {"status": "failed", "error": reason}
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)

    # ---------------------------------------------------------
    # DOWNLOAD FILE
    # ---------------------------------------------------------

    @tool
    async def download_file(
        self,
        remote_path: str,
        local_path: str | None = None,
    ):
        """Download one remote FTP file to the local machine."""
        remote_path = self._normalize_remote_path(remote_path)
        destination = local_path or self.config["local_path"]
        if not destination:
            raise ValueError("local_path must be provided for downloading")

        def _run():
            ftp = None
            try:
                ftp = self._connect()
                local_file = Path(destination)
                local_file.parent.mkdir(parents=True, exist_ok=True)
                with local_file.open("wb") as output:
                    ftp.retrbinary(
                        f"RETR {remote_path}",
                        output.write,
                        blocksize=self.BLOCK_SIZE,
                    )
                return {
                    "status": "success",
                    "remoteFile": remote_path,
                    "localFile": str(local_file),
                }
            except Exception as exc:
                logger.exception("Error downloading FTP file")
                code, reason = self._get_failure_details(exc)
                return {"status": "failed", "error": reason}
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)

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

        def _run():
            local_directory = Path(local_path)
            if not local_directory.is_dir():
                raise ValueError("Local path is not a directory")

            ftp = None
            try:
                ftp = self._connect()
                self._ensure_remote_directory(ftp, remote_path)
                uploaded_files = []
                for entry in local_directory.iterdir():
                    if not entry.is_file():
                        continue
                    remote_file = posixpath.join(remote_path, entry.name)
                    with entry.open("rb") as source:
                        ftp.storbinary(
                            f"STOR {remote_file}",
                            source,
                            blocksize=self.BLOCK_SIZE,
                        )
                    uploaded_files.append(remote_file)

                return {
                    "status": "success",
                    "uploadedCount": len(uploaded_files),
                    "uploadedFiles": uploaded_files,
                }
            except Exception as exc:
                logger.exception("Error uploading FTP files")
                code, reason = self._get_failure_details(exc)
                return {"status": "failed", "error": reason}
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)

    # ---------------------------------------------------------
    # DELETE FILE
    # ---------------------------------------------------------

    @tool
    async def delete_file(self, remote_path: str):
        """Delete one remote FTP file."""
        remote_path = self._normalize_remote_path(remote_path)

        def _run():
            ftp = None
            try:
                ftp = self._connect()
                ftp.delete(remote_path)
                return {"status": "success", "deletedFile": remote_path}
            except Exception as exc:
                logger.exception("Error deleting FTP file")
                code, reason = self._get_failure_details(exc)
                return {"status": "failed", "error": reason}
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)

    # ---------------------------------------------------------
    # CREATE DIRECTORY
    # ---------------------------------------------------------

    @tool
    async def create_directory(self, remote_path: str):
        """Create a remote FTP directory, including missing parents."""
        remote_path = self._normalize_remote_path(remote_path)

        def _run():
            ftp = None
            try:
                ftp = self._connect()
                self._ensure_remote_directory(ftp, remote_path)
                return {"status": "success", "directoryCreated": remote_path}
            except Exception as exc:
                logger.exception("Error creating FTP directory")
                code, reason = self._get_failure_details(exc)
                return {"status": "failed", "error": reason}
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)

    # ---------------------------------------------------------
    # GET FILE INFO
    # ---------------------------------------------------------

    @tool
    async def get_file_info(self, remote_path: str):
        """Get metadata for one remote FTP file or directory."""
        remote_path = self._normalize_remote_path(remote_path)

        def _run():
            ftp = None
            try:
                ftp = self._connect()
                parent = posixpath.dirname(remote_path) or "."
                target_name = posixpath.basename(remote_path)
                entries = self._list_directory_entries(ftp, parent)
                match = next(
                    (
                        item for item in entries
                        if item["name"] == target_name or item["path"] == remote_path
                    ),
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

                # Fallback for servers with incomplete directory listings.
                size = 0
                modified_time = 0.0
                try:
                    response = ftp.sendcmd(f"SIZE {remote_path}")
                    if response.startswith("213"):
                        size = int(response[3:].strip())
                except (ftplib.error_perm, ValueError):
                    pass
                try:
                    response = ftp.sendcmd(f"MDTM {remote_path}")
                    if response.startswith("213"):
                        modified_time = self._parse_ftp_modify(
                            response[3:].strip()
                        )
                except ftplib.error_perm:
                    pass

                original_directory = ftp.pwd()
                is_directory = False
                try:
                    ftp.cwd(remote_path)
                    is_directory = True
                except ftplib.error_perm:
                    pass
                finally:
                    try:
                        ftp.cwd(original_directory)
                    except Exception:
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
                code, reason = self._get_failure_details(exc)
                return {"status": "failed", "error": reason}
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)

    # ---------------------------------------------------------
    # METADATA DISCOVERY
    # ---------------------------------------------------------

    @staticmethod
    def _get_file_metadata(
        remote_path: str,
        file_attr: dict[str, Any],
    ) -> dict[str, Any]:
        """Return metadata in the same shape as SFTPHandler."""
        return {
            "filename": posixpath.basename(remote_path),
            "remotePath": remote_path,
            "size": file_attr.get("size", 0),
            "modifiedTime": file_attr.get("modifiedTime", 0.0),
        }

    def _scan_directory(
        self,
        ftp: ftplib.FTP,
        root_path: str,
    ) -> list[dict[str, Any]]:
        """Recursively scan confirmed regular files, mirroring SFTPHandler."""
        root_path = posixpath.normpath(root_path)

        # FTP has no portable stat/type-bit equivalent. CWD validates the root.
        original_directory = ftp.pwd()
        try:
            ftp.cwd(root_path)
        except ftplib.error_perm as exc:
            message = str(exc).lower()
            if message.startswith("550") and any(
                term in message for term in ("no such", "not found", "does not exist", "unavailable")
            ):
                raise FileNotFoundError("The requested remote path was not found.") from exc
            raise
        finally:
            try:
                ftp.cwd(original_directory)
            except Exception as exc:
                raise ConnectionError(
                    "Could not restore FTP working directory after root validation"
                ) from exc

        files: list[dict[str, Any]] = []
        directories = [root_path]
        visited_directories: set[str] = set()

        while directories:
            current_path = posixpath.normpath(directories.pop())
            if current_path in visited_directories:
                continue
            if not self._is_within_root(current_path, root_path):
                logger.warning("Skipping directory outside configured FTP root: %s", current_path)
                continue

            visited_directories.add(current_path)
            logger.debug("Scanning remote FTP directory: %s", current_path)
            entries = self._list_directory_entries(ftp, current_path)

            for entry in entries:
                if entry["name"] in (".", ".."):
                    continue
                remote_path = posixpath.normpath(posixpath.join(current_path, entry["name"]))
                if not self._is_within_root(remote_path, root_path):
                    logger.warning("Skipping FTP entry outside configured root: %s", remote_path)
                    continue

                entry_type = (entry.get("type") or "").lower()
                if entry_type in ("dir", "directory"):
                    directories.append(remote_path)
                elif entry_type == "file":
                    files.append(self._get_file_metadata(remote_path, entry))
                # Symlinks, special entries and unknown types are ignored.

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
        """Map FTP/network failures to the same status-code convention."""
        if isinstance(exc, ftplib.error_perm):
            message = str(exc).lower()
            if message.startswith("530"):
                return 401, "FTP authentication failed."
            if any(term in message for term in (
                "no such file", "not found", "does not exist", "file unavailable"
            )):
                return 404, "The requested remote path was not found."
            if message.startswith("550"):
                return 403, "Permission denied for the requested FTP operation."
            return 502, "FTP server permanently rejected the operation."

        if isinstance(exc, ftplib.error_temp):
            return 502, "FTP server temporarily rejected the operation."
        if isinstance(exc, ftplib.error_reply):
            return 502, "FTP server returned an unexpected response."
        if isinstance(exc, PermissionError):
            return 403, "Permission denied for the requested FTP operation."
        if isinstance(exc, FileNotFoundError):
            return 404, "The requested remote path was not found."
        if isinstance(exc, (socket.timeout, TimeoutError)):
            return 504, "FTP connection timed out."
        if isinstance(exc, OSError):
            if exc.errno in (errno.EACCES, errno.EPERM):
                return 403, "Permission denied for the requested FTP operation."
            if exc.errno == errno.ENOENT:
                return 404, "The requested remote path was not found."
            if exc.errno in (
                errno.ETIMEDOUT, errno.ECONNREFUSED,
                errno.EHOSTUNREACH, errno.ENETUNREACH,
            ):
                return 504, "FTP connection or network operation failed."
        if isinstance(exc, (ValueError, TypeError)):
            return 400, str(exc)
        if isinstance(exc, ftplib.all_errors):
            return 502, "FTP protocol or connection error."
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

        response = {
            "provider": self.config["protocol"].upper(),
            "agentStatus": {
                "status": status,
                "statusCode": 403 if status == "FAILED" else status_code,
                "reason": reason,
            },
        }

        if status == "SUCCESS":
            response.update({
                "credentials": self._get_connection_credentials(),
                "total_files_scanned": total_files_scanned,
                "remaining_files": remaining_files,
                "batch_count": batch_count,
                "files": files,
                "cursorData": cursor_data,
            })

        elif status == "FAILED":
            response.update({
                "credentials": self._get_connection_credentials(),
                "total_files_scanned": total_files_scanned,
                "remaining_files": remaining_files,
                "batch_count": batch_count,
                "files": files,
                "cursorData": cursor_data,
                "scanMetaData": scan_metadata,
            })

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

        query carries encrypted Control Tower credentials and jobInfo.cursorData.
        """
        if query is not None:
            try:
                self._apply_query_credentials(query)
            except Exception as exc:
                status_code, reason = self._get_failure_details(exc)
                return self._build_response(
                    files=[],
                    cursor_data=((query.get("jobInfo") or {}).get("cursorData")
                                 if isinstance(query, dict) else cursor),
                    status="FAILED",
                    status_code=status_code,
                    reason=reason,
                    total_files_scanned=None,
                    remaining_files=None,
                    batch_count=0,
                    scan_metadata={"batch_size": batch_size, "cursor": cursor},
                )

            if cursor is None:
                job_info = query.get("jobInfo") or {}
                cursor = job_info.get("cursorData")
                self.query_cursor_data = cursor
        elif cursor is None:
            cursor = self.query_cursor_data

        root_path = self.config["remote_directory"]
        host = self.config["host"]

        def _run():
            ftp = None
            try:
                if not isinstance(root_path, str) or not root_path.strip():
                    raise ValueError("remote_directory must be configured in FTPHandler")
                if not isinstance(batch_size, int) or isinstance(batch_size, bool):
                    raise ValueError("batch_size must be an integer")
                if batch_size <= 0:
                    raise ValueError("batch_size must be greater than zero")

                cursor_key = self._validate_cursor(cursor)
                ftp = self._connect()
                all_files = self._scan_directory(ftp, root_path)

                all_files.sort(key=lambda item: (item["modifiedTime"], item["remotePath"]))

                if cursor_key is not None:
                    cursor_timestamp, cursor_path = cursor_key
                    if cursor_path is None:
                        # Controller supplied a timestamp checkpoint without a
                        # path: only strictly newer files are eligible.
                        remaining_files = [
                            file for file in all_files
                            if file["modifiedTime"] > cursor_timestamp
                        ]
                    else:
                        # Preserve batch pagination for files sharing a timestamp.
                        remaining_files = [
                            file for file in all_files
                            if (file["modifiedTime"], file["remotePath"])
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
                    "FTP scan completed. Total files: %s, batch files: %s, hasMore: %s",
                    len(all_files), len(batch_files), has_more,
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
            finally:
                self._close_connection(ftp)

        return await self.sync_to_async(_run)