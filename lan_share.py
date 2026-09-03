#!/usr/bin/env python3
"""LAN Share v3.7.1 — production-hardened private LAN transfers."""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

try:
    import qrcode
    import qrcode.image.svg

    QR_AVAILABLE = True
except ImportError:
    QR_AVAILABLE = False

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    CERTIFICATE_SUPPORT_AVAILABLE = True
except ImportError:
    CERTIFICATE_SUPPORT_AVAILABLE = False

try:
    import pystray
    from PIL import Image, ImageDraw

    TRAY_AVAILABLE = True
except ImportError:
    TRAY_AVAILABLE = False


APP_NAME = "LAN Share"
APP_VERSION = "3.7.1"
SETTINGS_BACKUP_FORMAT = "lan-share-settings"
SETTINGS_BACKUP_SCHEMA = 1
SCHEMA_VERSIONS = {
    "devices": 4,
    "transfers": 3,
    "storage": 1,
    "security": 2,
    "activity": 1,
}
OFFLINE_AFTER_SECONDS = 14
HEARTBEAT_PERSIST_SECONDS = 30
MAX_JSON_BYTES = 64 * 1024
MAX_TRANSFER_BYTES = 16 * 1024 * 1024 * 1024
TRANSFER_CHUNK_BYTES = 256 * 1024
ENCRYPTED_CHUNK_BYTES = 1024 * 1024
AES_GCM_TAG_BYTES = 16
PAIR_TOKEN_SECONDS = 5 * 60
PENDING_TOKEN_SECONDS = 15 * 60
SESSION_SECONDS = 12 * 60 * 60
PIN_ATTEMPT_LIMIT = 5
PIN_ATTEMPT_WINDOW_SECONDS = 60
HOST_DEVICE_ID = "00000000-0000-4000-8000-000000000001"
DEVICE_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
ALLOWED_DEVICE_TYPES = {"desktop", "mobile", "tablet", "unknown"}
ALLOWED_PERMISSIONS = {"view", "upload", "full"}
ALLOWED_TRUST_STATES = {"pending", "trusted", "revoked"}
ALLOWED_LIFECYCLE_STATES = {"available", "expired", "destroyed", "revoked", "cleaned"}
ALLOWED_EXPIRY_SECONDS = {0, 60 * 60, 24 * 60 * 60, 7 * 24 * 60 * 60}
ALLOWED_DOWNLOAD_LIMITS = {0, 1, 3, 10}
BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
ALLOWED_STORAGE_QUOTA_GB = {0, 5, 10, 25, 50, 100, 250, 500}
ALLOWED_MINIMUM_FREE_GB = {0, 1, 2, 5, 10}
ALLOWED_RETENTION_DAYS = {0, 1, 7, 30, 90}
ALLOWED_BANDWIDTH_MBPS = {0, 1, 5, 10, 25, 50, 100}
DOWNLOAD_SESSION_SECONDS = 2 * 60 * 60
ACTIVITY_MAX_EVENTS = 2000


class AuthenticationError(Exception):
    """Raised when a device session is missing, expired, or invalid."""


class RateLimitError(Exception):
    """Raised after too many failed pairing-PIN attempts."""


class TransferUnavailableError(Exception):
    """Raised when encrypted content expired, self-destructed, or was revoked."""


class StorageLimitError(Exception):
    """Raised before a transfer would exceed the configured storage safety limits."""


class CorruptionError(Exception):
    """Raised when stored ciphertext no longer matches its upload-time digest."""


def token_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_encryption_public_key(value: Any) -> tuple[dict[str, str], str]:
    if not isinstance(value, dict):
        raise ValueError("This browser did not provide an encryption identity.")
    if value.get("kty") != "EC" or value.get("crv") != "P-256":
        raise ValueError("LAN Share requires a P-256 encryption identity.")
    x = value.get("x")
    y = value.get("y")
    if not all(
        isinstance(part, str) and len(part) == 43 and BASE64URL_RE.fullmatch(part)
        for part in (x, y)
    ):
        raise ValueError("The browser encryption identity is malformed.")
    normalized = {"kty": "EC", "crv": "P-256", "x": x, "y": y}
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return normalized, token_hash(canonical)[:24]


def require_base64url(value: Any, label: str, minimum: int, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not minimum <= len(value) <= maximum
        or not BASE64URL_RE.fullmatch(value)
    ):
        raise ValueError(f"Encrypted {label} is malformed.")
    try:
        base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Encrypted {label} is malformed.") from exc
    return value


def normalize_dedup_token(value: Any) -> str:
    """Validate a browser-keyed token without accepting a plaintext content hash."""
    if not isinstance(value, str) or len(value) != 43 or not BASE64URL_RE.fullmatch(value):
        raise ValueError("The private duplicate-detection token is invalid.")
    return value


def restrict_file_permissions(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        path.chmod(0o600)
    except OSError:
        pass


def resource_path(*parts: str) -> Path:
    """Return a bundled asset path in source and PyInstaller builds."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base.joinpath(*parts)


def default_data_dir() -> Path:
    if sys.platform == "win32":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home()))
        return root / "LANShare"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "LANShare"
    root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return root / "lan-share"


def now_iso(timestamp: float | None = None) -> str:
    value = time.time() if timestamp is None else timestamp
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")


def clean_device_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = " ".join(value.replace("\x00", "").split()).strip()
    return cleaned[:40]


def normalize_device_type(value: Any) -> str:
    return value if isinstance(value, str) and value in ALLOWED_DEVICE_TYPES else "unknown"


def normalize_permission(value: Any) -> str:
    return value if isinstance(value, str) and value in ALLOWED_PERMISSIONS else "full"


def permission_capabilities(permission: Any) -> dict[str, bool]:
    normalized = normalize_permission(permission)
    return {
        "can_view": normalized in {"view", "full"},
        "can_upload": normalized in {"upload", "full"},
    }


def valid_device_id(value: Any) -> bool:
    return isinstance(value, str) and bool(DEVICE_ID_RE.fullmatch(value))


def valid_tab_id(value: Any) -> bool:
    return isinstance(value, str) and 8 <= len(value) <= 80 and value.isascii()


def safe_filename(value: Any) -> tuple[str, str]:
    if not isinstance(value, str):
        raise ValueError("File name is missing.")
    display = Path(value.replace("\\", "/")).name
    display = "".join(character for character in display if ord(character) >= 32).strip()
    if not display or display in {".", ".."}:
        raise ValueError("File name is invalid.")
    display = display[:180]
    stored = re.sub(r"[^A-Za-z0-9._ -]+", "_", display).strip(" .")[:180]
    if not stored:
        stored = "shared-file"
    return display, stored


def detect_lan_ip() -> str:
    """Find the IPv4 address other devices on this LAN can reach."""
    candidates: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("8.8.8.8", 80))
            candidates.append(probe.getsockname()[0])
    except OSError:
        pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(info[4][0])
    except OSError:
        pass

    for address in candidates:
        if address and not address.startswith("127.") and address != "0.0.0.0":
            return address
    return "127.0.0.1"


def ensure_local_certificate(data_dir: Path, lan_ip: str, host_name: str) -> tuple[Path, Path]:
    if not CERTIFICATE_SUPPORT_AVAILABLE:
        raise RuntimeError("The cryptography package is required for secure encrypted transfers.")
    tls_dir = data_dir / "tls"
    cert_path = tls_dir / "lan-share-cert.pem"
    key_path = tls_dir / "lan-share-key.pem"
    expected_names = {"localhost", host_name}
    expected_ips = {"127.0.0.1", lan_ip}
    if cert_path.is_file() and key_path.is_file():
        try:
            certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = set(san.get_values_for_type(x509.DNSName))
            ips = {str(value) for value in san.get_values_for_type(x509.IPAddress)}
            expires = certificate.not_valid_after_utc
            if expected_names.issubset(names) and expected_ips.issubset(ips) and expires > datetime.now(timezone.utc) + timedelta(days=1):
                return cert_path, key_path
        except (OSError, ValueError, x509.ExtensionNotFound):
            pass

    tls_dir.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LAN Share Local"),
            x509.NameAttribute(NameOID.COMMON_NAME, lan_ip),
        ]
    )
    san_values: list[Any] = [x509.DNSName(name) for name in sorted(expected_names) if name]
    san_values.extend(x509.IPAddress(ipaddress.ip_address(value)) for value in sorted(expected_ips))
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(san_values), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )
    temporary_key = key_path.with_suffix(".tmp")
    temporary_cert = cert_path.with_suffix(".tmp")
    temporary_key.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    temporary_cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    os.replace(temporary_key, key_path)
    os.replace(temporary_cert, cert_path)
    restrict_file_permissions(key_path)
    restrict_file_permissions(cert_path)
    return cert_path, key_path


class DeviceStore:
    """Persistent trusted-device registry with hashed bearer sessions."""

    def __init__(self, path: Path, offline_after: int = OFFLINE_AFTER_SECONDS) -> None:
        self.path = path
        self.offline_after = offline_after
        self.lock = threading.RLock()
        self.devices: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, float]] = {}
        self._last_persisted = 0.0
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            schema = int(raw.get("schema", 1)) if isinstance(raw, dict) else 1
            records = raw.get("devices", []) if isinstance(raw, dict) else []
            for record in records:
                if isinstance(record, dict) and valid_device_id(record.get("id")):
                    record["id"] = record["id"].lower()
                    if "trust_state" not in record:
                        record["trust_state"] = "revoked" if record.get("revoked") else "pending"
                    if record["trust_state"] not in ALLOWED_TRUST_STATES:
                        record["trust_state"] = "pending"
                    record["revoked"] = record["trust_state"] == "revoked"
                    if schema < 3:
                        record.pop("session_token_hash", None)
                        record.pop("session_expires_at", None)
                        record.pop("pending_token_hash", None)
                        record.pop("pending_expires_at", None)
                    self.devices[record["id"]] = record
        except (OSError, ValueError, TypeError):
            backup = self.path.with_suffix(f".corrupt-{int(time.time())}.json")
            try:
                self.path.replace(backup)
            except OSError:
                pass

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": 4,
            "app_version": APP_VERSION,
            "devices": list(self.devices.values()),
        }
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)
        restrict_file_permissions(self.path)
        self._last_persisted = time.time()

    def flush(self) -> None:
        with self.lock:
            self._save_locked()

    def register_pending(
        self,
        device_id: Any,
        tab_id: Any,
        name: Any,
        device_type: Any,
        ip: str,
        user_agent: str,
        encryption_public_key: Any,
    ) -> tuple[dict[str, Any], bool, str]:
        clean_name = clean_device_name(name)
        if len(clean_name) < 2:
            raise ValueError("Enter a device name with at least 2 characters.")
        if not valid_tab_id(tab_id):
            raise ValueError("This browser session is invalid. Refresh and try again.")
        public_key, key_id = normalize_encryption_public_key(encryption_public_key)

        timestamp = time.time()
        with self.lock:
            resolved_id = device_id.lower() if valid_device_id(device_id) else str(uuid.uuid4())
            existing = self.devices.get(resolved_id)
            created = existing is None
            if existing is None:
                existing = {
                    "id": resolved_id,
                    "name": clean_name,
                    "type": normalize_device_type(device_type),
                    "registered_at": timestamp,
                    "last_seen": timestamp,
                    "ip": ip,
                    "user_agent": user_agent[:300],
                    "paired_via_qr": True,
                    "permission": "full",
                    "revoked": False,
                    "revoked_at": None,
                    "trust_state": "pending",
                    "approved_at": None,
                    "encryption_public_key": public_key,
                    "encryption_key_id": key_id,
                }
                self.devices[resolved_id] = existing
            else:
                if existing.get("trust_state") == "revoked":
                    raise PermissionError("Device access has been revoked by the host.")
                if (
                    existing.get("trust_state") == "trusted"
                    and existing.get("session_token_hash")
                    and float(existing.get("session_expires_at", 0)) > timestamp
                ):
                    raise PermissionError("This device is already trusted. Use its active session.")
                existing.update(
                    {
                        "name": clean_name,
                        "type": normalize_device_type(device_type),
                        "last_seen": timestamp,
                        "ip": ip,
                        "user_agent": user_agent[:300],
                        "paired_via_qr": True,
                        "trust_state": "pending",
                        "revoked": False,
                        "encryption_public_key": public_key,
                        "encryption_key_id": key_id,
                    }
                )
            pending_token = secrets.token_urlsafe(32)
            existing["pending_token_hash"] = token_hash(pending_token)
            existing["pending_expires_at"] = timestamp + PENDING_TOKEN_SECONDS
            existing.pop("session_token_hash", None)
            existing.pop("session_expires_at", None)
            self._save_locked()
            return self._public_locked(existing, timestamp), created, pending_token

    def set_encryption_key(self, device_id: Any, encryption_public_key: Any) -> dict[str, Any]:
        if not valid_device_id(device_id):
            raise KeyError("Device is not registered.")
        public_key, key_id = normalize_encryption_public_key(encryption_public_key)
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            if record.get("trust_state") != "trusted":
                raise PermissionError("Only a trusted device can publish an encryption identity.")
            record["encryption_public_key"] = public_key
            record["encryption_key_id"] = key_id
            record["encryption_key_updated_at"] = time.time()
            self._save_locked()
            return self._public_locked(record, time.time())

    def pairing_status(self, pending_token: Any) -> tuple[dict[str, Any], str | None]:
        if not isinstance(pending_token, str) or not pending_token:
            raise AuthenticationError("Pairing request is missing or expired.")
        hashed = token_hash(pending_token)
        timestamp = time.time()
        with self.lock:
            record = next(
                (
                    candidate
                    for candidate in self.devices.values()
                    if candidate.get("pending_token_hash")
                    and secrets.compare_digest(str(candidate["pending_token_hash"]), hashed)
                ),
                None,
            )
            if record is None or float(record.get("pending_expires_at", 0)) <= timestamp:
                raise AuthenticationError("Pairing request expired. Scan the host QR code again.")
            if record.get("trust_state") == "revoked":
                raise PermissionError("Pairing was declined or this device was revoked by the host.")
            session_token = None
            if record.get("trust_state") == "trusted":
                session_token = self._issue_session_locked(record, timestamp)
                record.pop("pending_token_hash", None)
                record.pop("pending_expires_at", None)
                self._save_locked()
            return self._public_locked(record, timestamp), session_token

    def approve(self, device_id: Any) -> dict[str, Any]:
        if not valid_device_id(device_id):
            raise KeyError("Device is not registered.")
        timestamp = time.time()
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            if record.get("trust_state") != "pending":
                raise ValueError("Only a pending device can be approved.")
            record["trust_state"] = "trusted"
            record["revoked"] = False
            record["approved_at"] = timestamp
            self._save_locked()
            return self._public_locked(record, timestamp)

    def authenticate(self, session_token: Any, device_id: Any) -> dict[str, Any]:
        if not isinstance(session_token, str) or not session_token or not valid_device_id(device_id):
            raise AuthenticationError("A trusted device session is required.")
        timestamp = time.time()
        hashed = token_hash(session_token)
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise AuthenticationError("Device session is not recognized.")
            if record.get("trust_state") == "revoked":
                raise PermissionError("Device access has been revoked by the host.")
            if record.get("trust_state") != "trusted":
                raise AuthenticationError("This device is waiting for host approval.")
            stored = str(record.get("session_token_hash", ""))
            if not stored or not secrets.compare_digest(stored, hashed):
                raise AuthenticationError("Device session is invalid. Pair this browser again.")
            if float(record.get("session_expires_at", 0)) <= timestamp:
                record.pop("session_token_hash", None)
                record.pop("session_expires_at", None)
                self._save_locked()
                raise AuthenticationError("Device session expired. Pair this browser again.")
            return self._public_locked(record, timestamp)

    def refresh_session(self, device_id: Any) -> float:
        timestamp = time.time()
        with self.lock:
            record = self.devices.get(str(device_id).lower())
            if record is None or record.get("trust_state") != "trusted":
                raise AuthenticationError("Device session is not recognized.")
            current_expiry = float(record.get("session_expires_at", 0))
            if current_expiry - timestamp > SESSION_SECONDS / 2:
                return current_expiry
            record["session_expires_at"] = timestamp + SESSION_SECONDS
            self._save_locked()
            return float(record["session_expires_at"])

    def _issue_session_locked(self, record: dict[str, Any], timestamp: float) -> str:
        session_token = secrets.token_urlsafe(32)
        record["session_token_hash"] = token_hash(session_token)
        record["session_expires_at"] = timestamp + SESSION_SECONDS
        record["last_session_at"] = timestamp
        return session_token

    def heartbeat(self, device_id: Any, tab_id: Any, ip: str) -> dict[str, Any]:
        if not valid_device_id(device_id) or not valid_tab_id(tab_id):
            raise KeyError("Unknown device session.")
        timestamp = time.time()
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            if record.get("trust_state") == "revoked":
                raise PermissionError("Device access has been revoked by the host.")
            if record.get("trust_state") != "trusted":
                raise AuthenticationError("This device is waiting for host approval.")
            record["last_seen"] = timestamp
            record["ip"] = ip
            self.sessions.setdefault(record["id"], {})[tab_id] = timestamp
            if timestamp - self._last_persisted >= HEARTBEAT_PERSIST_SECONDS:
                self._save_locked()
            return self._public_locked(record, timestamp)

    def rename(self, device_id: Any, name: Any) -> dict[str, Any]:
        clean_name = clean_device_name(name)
        if len(clean_name) < 2:
            raise ValueError("Enter a device name with at least 2 characters.")
        if not valid_device_id(device_id):
            raise KeyError("Device is not registered.")
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            if record.get("trust_state") != "trusted":
                raise PermissionError("Device access has been revoked by the host.")
            record["name"] = clean_name
            self._save_locked()
            return self._public_locked(record, time.time())

    def goodbye(self, device_id: Any, tab_id: Any) -> None:
        if not valid_device_id(device_id) or not valid_tab_id(tab_id):
            return
        with self.lock:
            tabs = self.sessions.get(device_id.lower())
            if tabs:
                tabs.pop(tab_id, None)
                if not tabs:
                    self.sessions.pop(device_id.lower(), None)

    def get(self, device_id: Any) -> dict[str, Any] | None:
        if not valid_device_id(device_id):
            return None
        with self.lock:
            record = self.devices.get(device_id.lower())
            return self._public_locked(record, time.time()) if record else None

    def list_devices(self) -> list[dict[str, Any]]:
        timestamp = time.time()
        with self.lock:
            self._prune_sessions_locked(timestamp)
            rows = [self._public_locked(record, timestamp) for record in self.devices.values()]
        def sort_key(row: dict[str, Any]) -> tuple[int, float]:
            if row["trust_state"] == "pending" and row["pairing_request_active"]:
                rank = 0
            elif row["trust_state"] == "trusted":
                rank = 1 if row["online"] else 2
            elif row["trust_state"] == "pending":
                rank = 3
            else:
                rank = 4
            return rank, -row["last_seen_unix"]

        return sorted(rows, key=sort_key)

    def set_permission(self, device_id: Any, permission: Any) -> dict[str, Any]:
        if not valid_device_id(device_id):
            raise KeyError("Device is not registered.")
        if not isinstance(permission, str) or permission not in ALLOWED_PERMISSIONS:
            raise ValueError("Choose View only, Upload only, or Full access.")
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            record["permission"] = permission
            self._save_locked()
            return self._public_locked(record, time.time())

    def set_revoked(self, device_id: Any, revoked: Any) -> dict[str, Any]:
        if not valid_device_id(device_id):
            raise KeyError("Device is not registered.")
        if not isinstance(revoked, bool):
            raise ValueError("Device revoke setting is invalid.")
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            timestamp = time.time()
            record["revoked"] = revoked
            record["revoked_at"] = timestamp if revoked else None
            record["trust_state"] = "revoked" if revoked else "pending"
            if revoked:
                self.sessions.pop(record["id"], None)
            record.pop("session_token_hash", None)
            record.pop("session_expires_at", None)
            if not revoked:
                record.pop("pending_token_hash", None)
                record.pop("pending_expires_at", None)
            self._save_locked()
            return self._public_locked(record, timestamp)

    def remove(self, device_id: Any) -> dict[str, Any]:
        if not valid_device_id(device_id):
            raise KeyError("Device is not registered.")
        with self.lock:
            record = self.devices.get(device_id.lower())
            if record is None:
                raise KeyError("Device is not registered.")
            public = self._public_locked(record, time.time())
            self.sessions.pop(record["id"], None)
            del self.devices[record["id"]]
            self._save_locked()
            return public

    def _prune_sessions_locked(self, timestamp: float) -> None:
        cutoff = timestamp - self.offline_after
        for device_id, tabs in list(self.sessions.items()):
            for tab_id, last_seen in list(tabs.items()):
                if last_seen < cutoff:
                    tabs.pop(tab_id, None)
            if not tabs:
                self.sessions.pop(device_id, None)

    def _public_locked(self, record: dict[str, Any], timestamp: float) -> dict[str, Any]:
        self._prune_sessions_locked(timestamp)
        trust_state = record.get("trust_state", "pending")
        revoked = trust_state == "revoked"
        online = bool(self.sessions.get(record["id"])) and trust_state == "trusted"
        last_seen = float(record.get("last_seen", 0))
        permission = normalize_permission(record.get("permission", "full"))
        return {
            "id": record["id"],
            "name": record.get("name", "Unnamed device"),
            "type": record.get("type", "unknown"),
            "ip": record.get("ip", "Unknown"),
            "online": online,
            "registered_at": now_iso(float(record.get("registered_at", last_seen))),
            "last_seen": now_iso(last_seen),
            "last_seen_unix": last_seen,
            "paired_via_qr": bool(record.get("paired_via_qr", False)),
            "permission": permission,
            "capabilities": permission_capabilities(permission),
            "revoked": revoked,
            "revoked_at": now_iso(float(record["revoked_at"])) if record.get("revoked_at") else None,
            "trust_state": trust_state,
            "trusted": trust_state == "trusted",
            "approved_at": now_iso(float(record["approved_at"])) if record.get("approved_at") else None,
            "session_expires_at": now_iso(float(record["session_expires_at"])) if record.get("session_expires_at") else None,
            "pairing_request_active": bool(
                record.get("pending_token_hash")
                and float(record.get("pending_expires_at", 0)) > timestamp
            ),
            "encryption_public_key": record.get("encryption_public_key"),
            "encryption_key_id": record.get("encryption_key_id"),
            "encryption_ready": bool(
                record.get("encryption_public_key") and record.get("encryption_key_id")
            ),
        }


class ActivityStore:
    """Bounded, crash-safe host activity and notification history."""

    def __init__(self, path: Path, max_events: int = ACTIVITY_MAX_EVENTS) -> None:
        self.path = path
        self.max_events = max_events
        self.lock = threading.RLock()
        self.events: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            rows = payload.get("events", []) if isinstance(payload, dict) else []
            self.events = [row for row in rows if isinstance(row, dict) and row.get("id")][-self.max_events :]
        except (OSError, ValueError, TypeError):
            backup = self.path.with_suffix(f".corrupt-{int(time.time())}.json")
            try:
                self.path.replace(backup)
            except OSError:
                pass

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps({"schema": 1, "app_version": APP_VERSION, "events": self.events}, indent=2),
            encoding="utf-8",
        )
        os.replace(temporary, self.path)
        restrict_file_permissions(self.path)

    def record(
        self,
        event_type: str,
        message: str,
        *,
        category: str = "system",
        severity: str = "info",
        actor_id: str | None = None,
        target_id: str | None = None,
        transfer_id: str | None = None,
        dedupe_key: str | None = None,
    ) -> dict[str, Any]:
        timestamp = time.time()
        with self.lock:
            if dedupe_key and any(row.get("dedupe_key") == dedupe_key for row in self.events[-300:]):
                return next(row for row in reversed(self.events) if row.get("dedupe_key") == dedupe_key)
            event = {
                "id": str(uuid.uuid4()),
                "type": str(event_type)[:80],
                "category": category if category in {"transfer", "device", "security", "storage", "system"} else "system",
                "severity": severity if severity in {"info", "success", "warning", "danger"} else "info",
                "message": str(message)[:240],
                "actor_id": actor_id,
                "target_id": target_id,
                "transfer_id": transfer_id,
                "created_at": now_iso(timestamp),
                "created_at_unix": timestamp,
                "dedupe_key": dedupe_key,
            }
            self.events.append(event)
            self.events = self.events[-self.max_events :]
            self._save_locked()
            return dict(event)

    def list_events(self, limit: int = 250) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self.lock:
            return [dict(row) for row in reversed(self.events[-limit:])]

    def clear(self) -> int:
        with self.lock:
            count = len(self.events)
            self.events = []
            self._save_locked()
            return count


def normalize_transfer_encryption(
    value: Any,
    sender: dict[str, Any],
    recipient: dict[str, Any],
    ciphertext_size: int,
) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("version") != 1:
        raise ValueError("Every new transfer must use the end-to-end encrypted chunk format.")
    if value.get("algorithm") != "ECDH-P256+A256GCM-CHUNKED":
        raise ValueError("The encrypted transfer algorithm is not supported.")
    original_size = value.get("original_size")
    chunk_size = value.get("chunk_size")
    chunk_count = value.get("chunk_count")
    if not isinstance(original_size, int) or isinstance(original_size, bool) or original_size < 0:
        raise ValueError("Original file size is invalid.")
    if original_size > MAX_TRANSFER_BYTES or chunk_size != ENCRYPTED_CHUNK_BYTES:
        raise ValueError("Encrypted file size or chunk size is invalid.")
    expected_count = max(1, (original_size + chunk_size - 1) // chunk_size)
    if chunk_count != expected_count:
        raise ValueError("Encrypted chunk count is invalid.")
    expected_ciphertext_size = original_size + chunk_count * AES_GCM_TAG_BYTES
    if ciphertext_size != expected_ciphertext_size:
        raise ValueError("Encrypted payload size does not match its authenticated chunks.")
    context = require_base64url(value.get("content_context"), "content context", 22, 22)
    iv_prefix = require_base64url(value.get("chunk_iv_prefix"), "chunk IV prefix", 11, 11)
    metadata_iv = require_base64url(value.get("metadata_iv"), "metadata IV", 16, 16)
    metadata_ciphertext = require_base64url(
        value.get("metadata_ciphertext"), "filename metadata", 22, 2048
    )
    filename_encrypted = value.get("filename_encrypted")
    if not isinstance(filename_encrypted, bool):
        raise ValueError("Encrypted filename setting is invalid.")

    envelopes = value.get("envelopes")
    participant_ids = {sender["id"], recipient["id"]}
    if not isinstance(envelopes, dict) or set(envelopes) != participant_ids:
        raise ValueError("Encryption keys must be wrapped for the sender and recipient.")
    normalized_envelopes: dict[str, dict[str, Any]] = {}
    for participant in (sender, recipient):
        if not participant.get("encryption_ready"):
            raise ValueError(f"{participant['name']} must reconnect before receiving encrypted files.")
        envelope = envelopes.get(participant["id"])
        if not isinstance(envelope, dict):
            raise ValueError("A participant encryption envelope is missing.")
        if envelope.get("recipient_key_id") != participant.get("encryption_key_id"):
            raise ValueError(f"{participant['name']}'s encryption identity changed. Refresh and try again.")
        ephemeral_key, _unused = normalize_encryption_public_key(envelope.get("ephemeral_public_key"))
        normalized_envelopes[participant["id"]] = {
            "recipient_key_id": participant["encryption_key_id"],
            "ephemeral_public_key": ephemeral_key,
            "wrap_iv": require_base64url(envelope.get("wrap_iv"), "key-wrap IV", 16, 16),
            "wrapped_key": require_base64url(envelope.get("wrapped_key"), "file key", 64, 64),
        }

    return {
        "version": 1,
        "algorithm": "ECDH-P256+A256GCM-CHUNKED",
        "original_size": original_size,
        "ciphertext_size": ciphertext_size,
        "chunk_size": chunk_size,
        "chunk_count": chunk_count,
        "content_context": context,
        "chunk_iv_prefix": iv_prefix,
        "metadata_iv": metadata_iv,
        "metadata_ciphertext": metadata_ciphertext,
        "filename_encrypted": filename_encrypted,
        "integrity": "AES-GCM-128",
        "envelopes": normalized_envelopes,
    }


def normalize_transfer_lifecycle(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        value = {}
    expiry_seconds = value.get("expiry_seconds", 24 * 60 * 60)
    download_limit = value.get("download_limit", 0)
    self_destruct = value.get("self_destruct", False)
    if expiry_seconds not in ALLOWED_EXPIRY_SECONDS:
        raise ValueError("Choose a supported transfer expiration.")
    if download_limit not in ALLOWED_DOWNLOAD_LIMITS:
        raise ValueError("Choose a supported download limit.")
    if not isinstance(self_destruct, bool):
        raise ValueError("Self-destruct setting is invalid.")
    if self_destruct:
        download_limit = 1
    return {
        "expiry_seconds": expiry_seconds,
        "download_limit": download_limit,
        "self_destruct": self_destruct,
    }


class StorageSettings:
    """Persistent host-owned limits for encrypted payload storage and network pacing."""

    def __init__(self, path: Path, files_dir: Path) -> None:
        self.path = path
        self.files_dir = files_dir
        self.lock = threading.RLock()
        self.quota_gb = 0
        self.minimum_free_gb = 1
        self.retention_days = 30
        self.auto_cleanup = True
        self.bandwidth_mbps = 0
        self.duplicate_detection = True
        self._load()

    def _load(self) -> None:
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            self._apply(payload, persist=False)
        except (OSError, ValueError, TypeError):
            return

    def _apply(self, payload: Any, persist: bool) -> None:
        if not isinstance(payload, dict):
            raise ValueError("Storage settings are invalid.")
        values = {
            "quota_gb": payload.get("quota_gb", self.quota_gb),
            "minimum_free_gb": payload.get("minimum_free_gb", self.minimum_free_gb),
            "retention_days": payload.get("retention_days", self.retention_days),
            "bandwidth_mbps": payload.get("bandwidth_mbps", self.bandwidth_mbps),
        }
        allowed = {
            "quota_gb": ALLOWED_STORAGE_QUOTA_GB,
            "minimum_free_gb": ALLOWED_MINIMUM_FREE_GB,
            "retention_days": ALLOWED_RETENTION_DAYS,
            "bandwidth_mbps": ALLOWED_BANDWIDTH_MBPS,
        }
        for name, value in values.items():
            if not isinstance(value, int) or isinstance(value, bool) or value not in allowed[name]:
                raise ValueError(f"Choose a supported {name.replace('_', ' ')} setting.")
        auto_cleanup = payload.get("auto_cleanup", self.auto_cleanup)
        duplicate_detection = payload.get("duplicate_detection", self.duplicate_detection)
        if not isinstance(auto_cleanup, bool) or not isinstance(duplicate_detection, bool):
            raise ValueError("Storage safety switches are invalid.")
        self.quota_gb = values["quota_gb"]
        self.minimum_free_gb = values["minimum_free_gb"]
        self.retention_days = values["retention_days"]
        self.bandwidth_mbps = values["bandwidth_mbps"]
        self.auto_cleanup = auto_cleanup
        self.duplicate_detection = duplicate_detection
        if persist:
            self._save_locked()

    def update(self, payload: Any) -> dict[str, Any]:
        with self.lock:
            self._apply(payload, persist=True)
            return self.public()

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "app_version": APP_VERSION,
                    "quota_gb": self.quota_gb,
                    "minimum_free_gb": self.minimum_free_gb,
                    "retention_days": self.retention_days,
                    "auto_cleanup": self.auto_cleanup,
                    "bandwidth_mbps": self.bandwidth_mbps,
                    "duplicate_detection": self.duplicate_detection,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        os.replace(temporary, self.path)
        restrict_file_permissions(self.path)

    def _disk_bytes(self) -> int:
        total = 0
        if not self.files_dir.exists():
            return 0
        for root, _directories, files in os.walk(self.files_dir):
            for filename in files:
                try:
                    total += (Path(root) / filename).stat().st_size
                except OSError:
                    continue
        return total

    def public(self, transfers: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
        with self.lock:
            self.files_dir.mkdir(parents=True, exist_ok=True)
            disk = shutil.disk_usage(self.files_dir)
            used = self._disk_bytes()
            reserved = 0
            if transfers:
                for record in transfers.values():
                    if record.get("lifecycle_state", "available") != "available":
                        continue
                    if record.get("status") in {"preparing", "uploading", "paused", "failed"}:
                        reserved += max(0, int(record.get("size", 0)) - int(record.get("bytes_received", 0)))
            quota_bytes = self.quota_gb * 1024**3
            minimum_free_bytes = self.minimum_free_gb * 1024**3
            return {
                "quota_gb": self.quota_gb,
                "quota_bytes": quota_bytes,
                "minimum_free_gb": self.minimum_free_gb,
                "minimum_free_bytes": minimum_free_bytes,
                "retention_days": self.retention_days,
                "auto_cleanup": self.auto_cleanup,
                "bandwidth_mbps": self.bandwidth_mbps,
                "duplicate_detection": self.duplicate_detection,
                "used_bytes": used,
                "reserved_bytes": reserved,
                "free_bytes": disk.free,
                "total_bytes": disk.total,
            }

    def preflight(self, required_bytes: int, transfers: dict[str, dict[str, Any]]) -> None:
        summary = self.public(transfers)
        logical = sum(
            int(record.get("size", 0))
            for record in transfers.values()
            if record.get("lifecycle_state", "available") == "available"
            and not record.get("content_destroyed", False)
        )
        quota_bytes = int(summary["quota_bytes"])
        if quota_bytes and logical + required_bytes > quota_bytes:
            raise StorageLimitError("Storage quota would be exceeded. Increase the quota or clean up old transfers.")
        if int(summary["free_bytes"]) - int(summary["reserved_bytes"]) - required_bytes < int(summary["minimum_free_bytes"]):
            raise StorageLimitError("Not enough safe disk space is available for this encrypted transfer.")

    @property
    def bytes_per_second(self) -> int:
        with self.lock:
            return int(self.bandwidth_mbps * 1_000_000 / 8) if self.bandwidth_mbps else 0


class TransferStore:
    """Persistent encrypted envelopes plus opaque, chunked on-disk payloads."""

    def __init__(
        self,
        path: Path,
        files_dir: Path,
        storage: StorageSettings | None = None,
    ) -> None:
        self.path = path
        self.files_dir = files_dir
        self.storage = storage or StorageSettings(path.parent / "storage.json", files_dir)
        self.lock = threading.RLock()
        self.transfers: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            records = raw.get("transfers", []) if isinstance(raw, dict) else []
            for record in records:
                if not isinstance(record, dict) or not valid_device_id(record.get("id")):
                    continue
                record["encrypted"] = bool(record.get("encryption"))
                record.setdefault("lifecycle_state", "available")
                record.setdefault("download_count", 0)
                record.setdefault("download_limit", 0)
                record.setdefault("self_destruct", False)
                record.setdefault("expires_at", None)
                record.setdefault("content_destroyed", False)
                record.setdefault("uploaded_parts", [])
                record.setdefault("chunk_digests", {})
                record.setdefault("dedup_token", None)
                record.setdefault("download_sessions", [])
                record.setdefault("last_completed_session_hash", None)
                record.setdefault("integrity_state", "unverified")
                transfer_dir = self.files_dir / record["id"]
                final_path = transfer_dir / str(record.get("storage_name", "payload.bin"))
                partial_path = transfer_dir / "payload.bin.part"
                if record.get("encrypted") and record.get("status") in {"preparing", "uploading", "paused", "failed"}:
                    encryption = record.get("encryption") or {}
                    expected_count = int(encryption.get("chunk_count", 0))
                    if final_path.is_file() and final_path.stat().st_size == int(record.get("size", -1)):
                        record["uploaded_parts"] = list(range(expected_count))
                        record["bytes_received"] = int(record["size"])
                        record["status"] = "sent"
                        record["sent_at"] = record.get("sent_at") or time.time()
                        record["error"] = None
                    else:
                        uploaded = sorted(
                            {
                                int(index)
                                for index in record.get("uploaded_parts", [])
                                if isinstance(index, int) and 0 <= index < expected_count
                            }
                        )
                        if not partial_path.is_file():
                            uploaded = []
                        elif uploaded:
                            verified_parts: list[int] = []
                            digests = record.get("chunk_digests") or {}
                            stride = int(encryption.get("chunk_size", ENCRYPTED_CHUNK_BYTES)) + AES_GCM_TAG_BYTES
                            try:
                                with partial_path.open("rb") as partial:
                                    for index in uploaded:
                                        expected_digest = digests.get(str(index))
                                        if not expected_digest:
                                            continue
                                        partial.seek(index * stride)
                                        content = partial.read(self._encrypted_part_length_locked(record, index))
                                        if secrets.compare_digest(
                                            hashlib.sha256(content).hexdigest(), expected_digest
                                        ):
                                            verified_parts.append(index)
                            except OSError:
                                verified_parts = []
                            uploaded = verified_parts
                        record["uploaded_parts"] = uploaded
                        record["bytes_received"] = sum(
                            self._encrypted_part_length_locked(record, index) for index in uploaded
                        )
                        record["status"] = "paused"
                        record["error"] = "Upload paused safely after the server stopped. Reselect the file to resume."
                if record.get("encrypted") and record.get("status") in {"sent", "delivered", "downloaded"}:
                    expected_count = int((record.get("encryption") or {}).get("chunk_count", 0))
                    if len(record.get("chunk_digests", {})) == expected_count and expected_count:
                        record["integrity_state"] = "verified"
                self.transfers[record["id"]] = record
            if records:
                self._save_locked()
        except (OSError, ValueError, TypeError):
            backup = self.path.with_suffix(f".corrupt-{int(time.time())}.json")
            try:
                self.path.replace(backup)
            except OSError:
                pass

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": 3,
            "app_version": APP_VERSION,
            "transfers": list(self.transfers.values()),
        }
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)
        restrict_file_permissions(self.path)

    def flush(self) -> None:
        with self.lock:
            self._save_locked()

    def storage_summary(self) -> dict[str, Any]:
        with self.lock:
            return self.storage.public(self.transfers)

    def create(
        self,
        sender: dict[str, Any],
        recipient: dict[str, Any],
        filename: Any,
        size: Any,
        content_type: Any,
        sensitive: Any = False,
        encryption: Any = None,
        lifecycle: Any = None,
        dedup_token: Any = None,
    ) -> dict[str, Any]:
        if sender["id"] == recipient["id"]:
            raise ValueError("Choose another device as the recipient.")
        if not isinstance(size, int) or isinstance(size, bool) or size < AES_GCM_TAG_BYTES:
            raise ValueError("Encrypted payload size is invalid.")
        if size > MAX_TRANSFER_BYTES + 4 * 1024 * 1024:
            raise ValueError("This file exceeds the 16 GB transfer limit.")
        if not isinstance(sensitive, bool):
            raise ValueError("Sensitive-file setting is invalid.")
        encryption_package = normalize_transfer_encryption(encryption, sender, recipient, size)
        lifecycle_settings = normalize_transfer_lifecycle(lifecycle)
        private_dedup_token = normalize_dedup_token(dedup_token) if dedup_token is not None else None
        if not self.storage.duplicate_detection:
            private_dedup_token = None
        if encryption_package["filename_encrypted"]:
            display_name = "Encrypted file"
        else:
            display_name, _unused = safe_filename(filename)
        timestamp = time.time()
        transfer_id = str(uuid.uuid4())
        expires_at = (
            timestamp + lifecycle_settings["expiry_seconds"]
            if lifecycle_settings["expiry_seconds"]
            else None
        )
        record = {
            "id": transfer_id,
            "sender_id": sender["id"],
            "sender_name": sender["name"],
            "recipient_id": recipient["id"],
            "recipient_name": recipient["name"],
            "filename": display_name,
            "storage_name": "payload.bin",
            "content_type": "application/octet-stream",
            "size": size,
            "bytes_received": 0,
            "uploaded_parts": [],
            "status": "preparing",
            "created_at": timestamp,
            "updated_at": timestamp,
            "sent_at": None,
            "delivered_at": None,
            "downloaded_at": None,
            "error": None,
            "sensitive": sensitive,
            "encrypted": True,
            "encryption": encryption_package,
            "lifecycle_state": "available",
            "expires_at": expires_at,
            "download_limit": lifecycle_settings["download_limit"],
            "download_count": 0,
            "self_destruct": lifecycle_settings["self_destruct"],
            "content_destroyed": False,
            "destroyed_at": None,
            "destroy_reason": None,
            "revoked_at": None,
            "revoked_by": None,
        }
        with self.lock:
            self.storage.preflight(size, self.transfers)
            record["dedup_token"] = private_dedup_token
            record["chunk_digests"] = {}
            record["download_sessions"] = []
            record["last_completed_session_hash"] = None
            record["integrity_state"] = "pending"
            self.transfers[transfer_id] = record
            self._save_locked()
            return self._public_locked(record)

    def prepare(
        self,
        sender: dict[str, Any],
        recipient: dict[str, Any],
        filename: Any,
        size: Any,
        content_type: Any,
        sensitive: Any = False,
        encryption: Any = None,
        lifecycle: Any = None,
        dedup_token: Any = None,
    ) -> tuple[dict[str, Any], str]:
        """Resume an incomplete match or suppress an already-stored private duplicate."""
        private_dedup_token = normalize_dedup_token(dedup_token) if dedup_token is not None else None
        if self.storage.duplicate_detection:
            with self.lock:
                matches = sorted(self.transfers.values(), key=lambda item: item.get("created_at", 0), reverse=True)
                lifecycle_changed = False
                for record in matches:
                    lifecycle_changed = self._refresh_lifecycle_locked(record, time.time()) or lifecycle_changed
                    if (
                        record.get("sender_id") != sender["id"]
                        or record.get("recipient_id") != recipient["id"]
                        or not private_dedup_token
                        or record.get("dedup_token") != private_dedup_token
                        or int(record.get("size", -1)) != size
                        or record.get("lifecycle_state", "available") != "available"
                        or record.get("content_destroyed", False)
                    ):
                        continue
                    disposition = (
                        "resumed"
                        if record.get("status") in {"preparing", "uploading", "paused", "failed"}
                        else "duplicate"
                    )
                    if lifecycle_changed:
                        self._save_locked()
                    return self._public_locked(record), disposition
                if lifecycle_changed:
                    self._save_locked()
        return (
            self.create(
                sender,
                recipient,
                filename,
                size,
                content_type,
                sensitive,
                encryption,
                lifecycle,
                private_dedup_token,
            ),
            "created",
        )

    def receive_upload(
        self,
        transfer_id: str,
        sender_id: str,
        stream: Any,
        content_length: int,
    ) -> dict[str, Any]:
        """Retain v3.3 payload support only for records migrated from that release."""
        with self.lock:
            record = self._require_locked(transfer_id)
            if record.get("encrypted"):
                raise ValueError("Encrypted uploads require authenticated numbered chunks.")
            if record["sender_id"] != sender_id:
                raise PermissionError("Only the sender can upload this file.")
            if content_length != int(record.get("size", -1)):
                raise ValueError("Upload size does not match the selected file.")
            if record.get("status") not in {"preparing", "failed"}:
                raise ValueError("This transfer has already been uploaded.")
            record["status"] = "uploading"
            record["error"] = None
        transfer_dir = self.files_dir / transfer_id
        transfer_dir.mkdir(parents=True, exist_ok=True)
        partial_path = transfer_dir / f"{record['storage_name']}.part"
        final_path = transfer_dir / record["storage_name"]
        received = 0
        try:
            with partial_path.open("wb") as output:
                while received < content_length:
                    chunk = stream.read(min(TRANSFER_CHUNK_BYTES, content_length - received))
                    if not chunk:
                        raise ConnectionError("Upload stopped before the file was complete.")
                    output.write(chunk)
                    received += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            os.replace(partial_path, final_path)
            with self.lock:
                timestamp = time.time()
                record = self._require_locked(transfer_id)
                record.update(
                    status="sent",
                    bytes_received=received,
                    sent_at=timestamp,
                    updated_at=timestamp,
                )
                self._save_locked()
                return self._public_locked(record)
        except Exception as exc:
            with self.lock:
                record = self._require_locked(transfer_id)
                record.update(
                    status="failed", error=str(exc)[:180], bytes_received=received, updated_at=time.time()
                )
                self._save_locked()
            raise

    def receive_upload_chunk(
        self,
        transfer_id: str,
        sender_id: str,
        part_index: int,
        part_count: int,
        content: bytes,
    ) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            self._ensure_available_locked(record)
            if record["sender_id"] != sender_id:
                raise PermissionError("Only the sender can upload this file.")
            encryption = record.get("encryption")
            if not record.get("encrypted") or not isinstance(encryption, dict):
                raise ValueError("This is not a resumable encrypted transfer.")
            expected_count = int(encryption["chunk_count"])
            if part_count != expected_count or not 0 <= part_index < expected_count:
                raise ValueError("Encrypted upload chunk number is invalid.")
            plain_length = int(encryption["chunk_size"])
            if part_index == expected_count - 1:
                plain_length = int(encryption["original_size"]) - plain_length * (expected_count - 1)
            expected_length = plain_length + AES_GCM_TAG_BYTES
            if len(content) != expected_length:
                raise ValueError("Encrypted upload chunk length is invalid.")
            if record.get("status") not in {"preparing", "uploading", "paused", "failed"}:
                if record.get("status") in {"sent", "delivered", "downloaded"}:
                    return self._public_locked(record)
                raise ValueError("This transfer cannot accept more encrypted chunks.")

            transfer_dir = self.files_dir / transfer_id
            transfer_dir.mkdir(parents=True, exist_ok=True)
            partial_path = transfer_dir / "payload.bin.part"
            mode = "r+b" if partial_path.exists() else "w+b"
            offset = part_index * (int(encryption["chunk_size"]) + AES_GCM_TAG_BYTES)
            digest = hashlib.sha256(content).hexdigest()
            recorded_digest = (record.get("chunk_digests") or {}).get(str(part_index))
            if recorded_digest and not secrets.compare_digest(recorded_digest, digest):
                raise ValueError("Retried encrypted chunk does not match the original upload plan.")
            try:
                with partial_path.open(mode) as output:
                    if part_index in {int(index) for index in record.get("uploaded_parts", [])}:
                        output.seek(offset)
                        existing = output.read(expected_length)
                        if len(existing) == expected_length and hashlib.sha256(existing).hexdigest() == digest:
                            record["status"] = "uploading"
                            record["error"] = None
                            record["updated_at"] = time.time()
                            self._save_locked()
                            return self._public_locked(record)
                    output.seek(offset)
                    output.write(content)
                    output.flush()
                    os.fsync(output.fileno())
            except OSError as exc:
                record.update(status="failed", error="Encrypted chunk could not be stored.", updated_at=time.time())
                self._save_locked()
                raise ConnectionError("Encrypted chunk could not be stored.") from exc

            uploaded_parts = {int(index) for index in record.get("uploaded_parts", [])}
            uploaded_parts.add(part_index)
            record["uploaded_parts"] = sorted(uploaded_parts)
            record.setdefault("chunk_digests", {})[str(part_index)] = digest
            record["status"] = "uploading"
            record["error"] = None
            record["bytes_received"] = sum(
                self._encrypted_part_length_locked(record, index) for index in uploaded_parts
            )
            record["updated_at"] = time.time()
            if len(uploaded_parts) == expected_count:
                if partial_path.stat().st_size != int(record["size"]):
                    raise ValueError("Encrypted payload assembly failed its size check.")
                final_path = transfer_dir / record["storage_name"]
                os.replace(partial_path, final_path)
                timestamp = time.time()
                record.update(
                    status="sent",
                    bytes_received=int(record["size"]),
                    sent_at=timestamp,
                    updated_at=timestamp,
                    integrity_state="verified",
                )
            self._save_locked()
            return self._public_locked(record)

    def _encrypted_part_length_locked(self, record: dict[str, Any], index: int) -> int:
        encryption = record["encryption"]
        plain_length = int(encryption["chunk_size"])
        if index == int(encryption["chunk_count"]) - 1:
            plain_length = int(encryption["original_size"]) - plain_length * index
        return plain_length + AES_GCM_TAG_BYTES

    def upload_status(self, transfer_id: str, sender_id: str) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            if record["sender_id"] != sender_id:
                raise PermissionError("Only the sender can inspect upload recovery state.")
            if not record.get("encrypted"):
                raise ValueError("This legacy transfer does not support chunk recovery.")
            chunk_count = int(record["encryption"]["chunk_count"])
            uploaded = sorted({int(index) for index in record.get("uploaded_parts", [])})
            return {
                "transfer": self._public_locked(record),
                "uploaded_parts": uploaded,
                "missing_parts": [index for index in range(chunk_count) if index not in uploaded],
                "chunk_count": chunk_count,
                "resumable": record.get("status") in {"preparing", "uploading", "paused", "failed"},
            }

    def pause_upload(self, transfer_id: str, sender_id: str) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            if record["sender_id"] != sender_id:
                raise PermissionError("Only the sender can pause this upload.")
            if record.get("status") in {"preparing", "uploading", "failed"}:
                record["status"] = "paused"
                record["error"] = None
                record["updated_at"] = time.time()
                self._save_locked()
            return self._public_locked(record)

    def start_download_session(
        self,
        transfer_id: str,
        device_id: str,
        supplied_token: Any = None,
    ) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            self._validate_download_locked(record, device_id)
            self._prune_download_sessions_locked(record)
            if isinstance(supplied_token, str) and 20 <= len(supplied_token) <= 160:
                supplied_hash = token_hash(supplied_token)
                for session in record.get("download_sessions", []):
                    if session.get("device_id") == device_id and secrets.compare_digest(
                        str(session.get("token_hash", "")), supplied_hash
                    ):
                        session["updated_at"] = time.time()
                        self._save_locked()
                        return {
                            "token": supplied_token,
                            "completed_parts": list(session.get("completed_parts", [])),
                            "transfer": self._public_locked(record),
                            "resumed": True,
                        }
            protected = bool(record.get("self_destruct") or int(record.get("download_limit", 0)))
            if protected and record.get("download_sessions"):
                raise TransferUnavailableError(
                    "A protected download is already in progress. Resume it in the same browser or wait for it to expire."
                )
            raw_token = secrets.token_urlsafe(32)
            timestamp = time.time()
            session = {
                "token_hash": token_hash(raw_token),
                "device_id": device_id,
                "created_at": timestamp,
                "updated_at": timestamp,
                "completed_parts": [],
            }
            record.setdefault("download_sessions", []).append(session)
            record["updated_at"] = timestamp
            self._save_locked()
            return {
                "token": raw_token,
                "completed_parts": [],
                "transfer": self._public_locked(record),
                "resumed": False,
            }

    def _download_session_locked(
        self, record: dict[str, Any], device_id: str, raw_token: Any
    ) -> dict[str, Any]:
        if not isinstance(raw_token, str) or not raw_token:
            raise TransferUnavailableError("A resumable download session is required.")
        supplied_hash = token_hash(raw_token)
        self._prune_download_sessions_locked(record)
        for session in record.get("download_sessions", []):
            if session.get("device_id") == device_id and secrets.compare_digest(
                str(session.get("token_hash", "")), supplied_hash
            ):
                session["updated_at"] = time.time()
                return session
        raise TransferUnavailableError("The resumable download session expired. Start the download again.")

    def _prune_download_sessions_locked(self, record: dict[str, Any]) -> bool:
        cutoff = time.time() - DOWNLOAD_SESSION_SECONDS
        before = list(record.get("download_sessions", []))
        record["download_sessions"] = [
            session for session in before if float(session.get("updated_at", 0)) > cutoff
        ]
        return len(before) != len(record["download_sessions"])

    def mark_download_range(
        self,
        transfer_id: str,
        device_id: str,
        raw_token: Any,
        start: int,
        end: int,
    ) -> None:
        with self.lock:
            record = self._require_locked(transfer_id)
            session = self._download_session_locked(record, device_id, raw_token)
            part_index = self._range_part_index_locked(record, start, end)
            completed = {int(index) for index in session.get("completed_parts", [])}
            completed.add(part_index)
            session["completed_parts"] = sorted(completed)
            session["updated_at"] = time.time()
            self._save_locked()

    def complete_download_session(
        self, transfer_id: str, device_id: str, raw_token: Any
    ) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            if record["recipient_id"] != device_id:
                raise PermissionError("This file belongs to another recipient.")
            if (
                isinstance(raw_token, str)
                and record.get("last_completed_session_hash")
                and secrets.compare_digest(record["last_completed_session_hash"], token_hash(raw_token))
            ):
                return self._public_locked(record)
            session = self._download_session_locked(record, device_id, raw_token)
            expected = int((record.get("encryption") or {}).get("chunk_count", 0))
            completed = {int(index) for index in session.get("completed_parts", [])}
            if expected <= 0 or completed != set(range(expected)):
                raise ValueError("The resumable download has not received every authenticated chunk.")
            record["download_sessions"] = [
                candidate
                for candidate in record.get("download_sessions", [])
                if candidate is not session
            ]
            record["last_completed_session_hash"] = token_hash(raw_token)
            record["download_count"] = int(record.get("download_count", 0)) + 1
            return self._complete_download_locked(record, device_id)

    def _range_part_index_locked(self, record: dict[str, Any], start: int, end: int) -> int:
        encryption = record.get("encryption")
        if not isinstance(encryption, dict):
            raise ValueError("Only encrypted chunk ranges can be resumed.")
        stride = int(encryption["chunk_size"]) + AES_GCM_TAG_BYTES
        if start < 0 or start % stride:
            raise ValueError("Resume ranges must align to authenticated encrypted chunks.")
        index = start // stride
        if not 0 <= index < int(encryption["chunk_count"]):
            raise ValueError("Resume range is outside the encrypted payload.")
        expected_end = start + self._encrypted_part_length_locked(record, index) - 1
        if end != expected_end:
            raise ValueError("Resume ranges must contain exactly one authenticated encrypted chunk.")
        return index

    def verify_range(self, transfer_id: str, start: int, end: int, path: Path) -> int:
        with self.lock:
            record = self._require_locked(transfer_id)
            index = self._range_part_index_locked(record, start, end)
            expected_digest = (record.get("chunk_digests") or {}).get(str(index))
        if not expected_digest:
            return index
        with path.open("rb") as source:
            source.seek(start)
            content = source.read(end - start + 1)
        if len(content) != end - start + 1 or not secrets.compare_digest(
            hashlib.sha256(content).hexdigest(), expected_digest
        ):
            with self.lock:
                record = self._require_locked(transfer_id)
                record["integrity_state"] = "corrupt"
                record["error"] = f"Stored encrypted chunk {index + 1} failed its ciphertext digest check."
                record["updated_at"] = time.time()
                self._save_locked()
            raise CorruptionError("Stored ciphertext failed its integrity preflight. The file was not downloaded.")
        return index

    def list_for(self, device_id: str) -> list[dict[str, Any]]:
        if not valid_device_id(device_id):
            raise ValueError("Device identity is invalid.")
        with self.lock:
            changed = False
            visible = []
            timestamp = time.time()
            for record in self.transfers.values():
                changed = self._refresh_lifecycle_locked(record, timestamp) or changed
                if device_id not in {record["sender_id"], record["recipient_id"]}:
                    continue
                public = self._public_locked(record)
                public["direction"] = "outgoing" if record["sender_id"] == device_id else "incoming"
                visible.append(public)
            if changed:
                self._save_locked()
        return sorted(visible, key=lambda item: item["created_at_unix"], reverse=True)

    def delete(self, transfer_id: str) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            public = self._public_locked(record)
            transfer_dir = self.files_dir / record["id"]
            if transfer_dir.exists():
                shutil.rmtree(transfer_dir)
            del self.transfers[record["id"]]
            self._save_locked()
            return public

    def clear_history(self, scope: Any) -> list[dict[str, Any]]:
        if scope not in {"completed", "failed", "unavailable", "all"}:
            raise ValueError("Choose completed, failed, unavailable, or all transfer history.")
        with self.lock:
            selected: list[dict[str, Any]] = []
            for record in self.transfers.values():
                if scope == "completed":
                    matches = record.get("status") == "downloaded"
                elif scope == "failed":
                    matches = record.get("status") in {"failed", "paused"}
                elif scope == "unavailable":
                    matches = record.get("lifecycle_state", "available") != "available"
                else:
                    matches = True
                if matches:
                    selected.append(record)
            deleted: list[dict[str, Any]] = []
            for record in selected:
                transfer_dir = self.files_dir / record["id"]
                if transfer_dir.exists():
                    shutil.rmtree(transfer_dir)
                deleted.append(self._public_locked(record))
                del self.transfers[record["id"]]
            if deleted:
                self._save_locked()
            return deleted

    def purge_expired(self) -> int:
        with self.lock:
            timestamp = time.time()
            changed = sum(
                1 for record in self.transfers.values()
                if self._refresh_lifecycle_locked(record, timestamp)
            )
            if changed:
                self._save_locked()
            return changed

    def apply_retention(self) -> int:
        if not self.storage.auto_cleanup or not self.storage.retention_days:
            return 0
        cutoff = time.time() - self.storage.retention_days * 24 * 60 * 60
        with self.lock:
            changed = 0
            sessions_changed = False
            for record in self.transfers.values():
                sessions_changed = self._prune_download_sessions_locked(record) or sessions_changed
                if (
                    record.get("lifecycle_state", "available") != "available"
                    or record.get("content_destroyed", False)
                    or record.get("download_sessions")
                ):
                    continue
                reference_time = float(record.get("sent_at") or record.get("created_at") or 0)
                if reference_time <= cutoff:
                    self._destroy_payload_locked(
                        record,
                        "cleaned",
                        f"Automatic retention cleanup erased ciphertext after {self.storage.retention_days} days.",
                    )
                    changed += 1
            if changed or sessions_changed:
                self._save_locked()
            return changed

    def diagnostics(self) -> dict[str, Any]:
        issues: list[dict[str, str]] = []
        checked = 0
        verified = 0
        unverified = 0
        with self.lock:
            snapshots = [dict(record) for record in self.transfers.values()]
        for record in snapshots:
            if record.get("lifecycle_state", "available") != "available" or record.get("content_destroyed"):
                continue
            if record.get("status") not in {"sent", "delivered", "downloaded"}:
                continue
            checked += 1
            path = self.files_dir / record["id"] / str(record.get("storage_name", "payload.bin"))
            if not path.is_file():
                issues.append({"transfer_id": record["id"], "issue": "Encrypted payload is missing."})
                continue
            if path.stat().st_size != int(record.get("size", -1)):
                issues.append({"transfer_id": record["id"], "issue": "Stored payload size does not match its record."})
                continue
            encryption = record.get("encryption") if record.get("encrypted") else None
            digests = record.get("chunk_digests") or {}
            if not encryption or len(digests) != int(encryption.get("chunk_count", 0)):
                unverified += 1
                continue
            bad_part = None
            with path.open("rb") as source:
                for index in range(int(encryption["chunk_count"])):
                    expected_length = self._encrypted_part_length_locked(record, index)
                    content = source.read(expected_length)
                    expected_digest = digests.get(str(index), "")
                    if len(content) != expected_length or not secrets.compare_digest(
                        hashlib.sha256(content).hexdigest(), expected_digest
                    ):
                        bad_part = index
                        break
            if bad_part is None:
                verified += 1
            else:
                issues.append(
                    {
                        "transfer_id": record["id"],
                        "issue": f"Encrypted chunk {bad_part + 1} failed its stored digest.",
                    }
                )
        return {
            "checked_transfers": checked,
            "verified_transfers": verified,
            "legacy_unverified_transfers": unverified,
            "corrupt_transfers": len(issues),
            "issues": issues[:100],
            "checked_at": now_iso(time.time()),
        }

    def acknowledge(self, transfer_id: str, device_id: str, state: str) -> dict[str, Any]:
        if state not in {"delivered", "downloaded"}:
            raise ValueError("Transfer acknowledgement is invalid.")
        with self.lock:
            record = self._require_locked(transfer_id)
            if record["recipient_id"] != device_id:
                raise PermissionError("Only the recipient can acknowledge this transfer.")
            if record["status"] in {"preparing", "uploading", "failed"}:
                raise ValueError("The file has not been sent successfully.")
            timestamp = time.time()
            if state == "delivered" and not record.get("delivered_at"):
                record["delivered_at"] = timestamp
                if record["status"] == "sent":
                    record["status"] = "delivered"
            if state == "downloaded":
                record["delivered_at"] = record.get("delivered_at") or timestamp
                record["downloaded_at"] = record.get("downloaded_at") or timestamp
                record["status"] = "downloaded"
            record["updated_at"] = timestamp
            self._save_locked()
            return self._public_locked(record)

    def set_sensitive(self, transfer_id: str, device_id: str, sensitive: Any) -> dict[str, Any]:
        if not isinstance(sensitive, bool):
            raise ValueError("Sensitive-file setting is invalid.")
        with self.lock:
            record = self._require_locked(transfer_id)
            if device_id not in {record["sender_id"], record["recipient_id"]}:
                raise PermissionError("Only the sender or recipient can change this privacy flag.")
            record["sensitive"] = sensitive
            record["updated_at"] = time.time()
            self._save_locked()
            return self._public_locked(record)

    def revoke(self, transfer_id: str, device_id: str) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            if record["sender_id"] != device_id:
                raise PermissionError("Only the sender can revoke this transfer.")
            if record.get("lifecycle_state") != "revoked":
                record["revoked_by"] = device_id
                record["revoked_at"] = time.time()
                self._destroy_payload_locked(record, "revoked", "Sender revoked access and erased the key envelope.")
                self._save_locked()
            return self._public_locked(record)

    def download_target(self, transfer_id: str, device_id: str) -> tuple[dict[str, Any], Path]:
        with self.lock:
            record = self._require_locked(transfer_id)
            self._validate_download_locked(record, device_id)
            path = self.files_dir / transfer_id / record["storage_name"]
            if not path.is_file():
                raise FileNotFoundError("The encrypted payload is missing from the host.")
            return self._public_locked(record), path

    def begin_download(
        self,
        transfer_id: str,
        device_id: str,
        partial: bool,
        download_session: Any = None,
    ) -> tuple[dict[str, Any], Path, bool]:
        with self.lock:
            record = self._require_locked(transfer_id)
            self._validate_download_locked(record, device_id)
            protected = bool(record.get("self_destruct") or int(record.get("download_limit", 0)))
            if partial and download_session:
                self._download_session_locked(record, device_id, download_session)
            elif partial and protected:
                raise TransferUnavailableError("A resumable download session is required for this protected transfer.")
            path = self.files_dir / transfer_id / record["storage_name"]
            if not path.is_file():
                raise FileNotFoundError("The encrypted payload is missing from the host.")
            reserved = not partial
            if reserved:
                record["download_count"] = int(record.get("download_count", 0)) + 1
                record["updated_at"] = time.time()
                self._save_locked()
            return self._public_locked(record), path, reserved

    def cancel_download(self, transfer_id: str, device_id: str) -> None:
        with self.lock:
            record = self._require_locked(transfer_id)
            if record["recipient_id"] != device_id:
                return
            record["download_count"] = max(0, int(record.get("download_count", 0)) - 1)
            record["updated_at"] = time.time()
            self._save_locked()

    def complete_download(self, transfer_id: str, device_id: str) -> dict[str, Any]:
        with self.lock:
            record = self._require_locked(transfer_id)
            return self._complete_download_locked(record, device_id)

    def _complete_download_locked(self, record: dict[str, Any], device_id: str) -> dict[str, Any]:
        if record["recipient_id"] != device_id:
            raise PermissionError("This file belongs to another recipient.")
        timestamp = time.time()
        record["delivered_at"] = record.get("delivered_at") or timestamp
        record["downloaded_at"] = timestamp
        record["status"] = "downloaded"
        record["updated_at"] = timestamp
        limit = int(record.get("download_limit", 0))
        if record.get("self_destruct"):
            self._destroy_payload_locked(
                record, "destroyed", "Self-destruct completed after the first download."
            )
        elif limit and int(record.get("download_count", 0)) >= limit:
            self._destroy_payload_locked(
                record, "destroyed", "The encrypted payload reached its download limit."
            )
        self._save_locked()
        return self._public_locked(record)

    def _validate_download_locked(self, record: dict[str, Any], device_id: str) -> None:
        if record["recipient_id"] != device_id:
            raise PermissionError("This file belongs to another recipient.")
        self._ensure_available_locked(record)
        if record["status"] in {"preparing", "uploading", "paused", "failed"}:
            raise ValueError("This file is not ready to download.")
        limit = int(record.get("download_limit", 0))
        if limit and int(record.get("download_count", 0)) >= limit:
            self._destroy_payload_locked(
                record, "destroyed", "The encrypted payload reached its download limit."
            )
            self._save_locked()
            raise TransferUnavailableError("This transfer reached its download limit.")

    def _ensure_available_locked(self, record: dict[str, Any]) -> None:
        changed = self._refresh_lifecycle_locked(record, time.time())
        if changed:
            self._save_locked()
        state = record.get("lifecycle_state", "available")
        if state != "available" or record.get("content_destroyed"):
            messages = {
                "expired": "This transfer expired and its encrypted payload was erased.",
                "destroyed": "This transfer self-destructed or reached its download limit.",
                "revoked": "The sender revoked this transfer and erased its key envelope.",
                "cleaned": "Host retention cleanup erased this transfer's encrypted payload.",
            }
            raise TransferUnavailableError(messages.get(state, "This transfer is no longer available."))

    def _refresh_lifecycle_locked(self, record: dict[str, Any], timestamp: float) -> bool:
        expires_at = record.get("expires_at")
        if (
            record.get("lifecycle_state", "available") == "available"
            and expires_at
            and float(expires_at) <= timestamp
        ):
            self._destroy_payload_locked(record, "expired", "Transfer expiration erased the payload.")
            return True
        return False

    def _destroy_payload_locked(self, record: dict[str, Any], state: str, reason: str) -> None:
        transfer_dir = self.files_dir / record["id"]
        for filename in {str(record.get("storage_name", "payload.bin")), "payload.bin.part"}:
            try:
                (transfer_dir / filename).unlink(missing_ok=True)
            except OSError:
                pass
        record["lifecycle_state"] = state
        record["content_destroyed"] = True
        record["destroyed_at"] = time.time()
        record["destroy_reason"] = reason
        record["updated_at"] = time.time()
        record["download_sessions"] = []
        encryption = record.get("encryption")
        if isinstance(encryption, dict):
            encryption["envelopes"] = {}

    def _require_locked(self, transfer_id: str) -> dict[str, Any]:
        if not valid_device_id(transfer_id) or transfer_id not in self.transfers:
            raise KeyError("Transfer was not found.")
        return self.transfers[transfer_id]

    @staticmethod
    def _public_locked(record: dict[str, Any]) -> dict[str, Any]:
        ciphertext_size = int(record.get("size", 0))
        encryption = record.get("encryption") if record.get("encrypted") else None
        original_size = int(encryption.get("original_size", ciphertext_size)) if encryption else ciphertext_size
        received = int(record.get("bytes_received", 0))
        progress = 100 if ciphertext_size == 0 and record.get("status") not in {"preparing", "uploading"} else 0
        if ciphertext_size > 0:
            progress = min(100, round((received / ciphertext_size) * 100, 1))
        expires_at = float(record["expires_at"]) if record.get("expires_at") else None
        download_limit = int(record.get("download_limit", 0))
        download_count = int(record.get("download_count", 0))
        return {
            "id": record["id"],
            "sender_id": record["sender_id"],
            "sender_name": record["sender_name"],
            "recipient_id": record["recipient_id"],
            "recipient_name": record["recipient_name"],
            "filename": record["filename"],
            "content_type": record.get("content_type", "application/octet-stream"),
            "size": original_size,
            "ciphertext_size": ciphertext_size,
            "bytes_received": received,
            "progress": progress,
            "status": record["status"],
            "resumable": bool(
                encryption and record.get("status") in {"preparing", "uploading", "paused", "failed"}
            ),
            "uploaded_chunks": len(record.get("uploaded_parts", [])),
            "chunk_count": int(encryption.get("chunk_count", 0)) if encryption else 0,
            "integrity_state": record.get("integrity_state", "unverified"),
            "created_at": now_iso(float(record["created_at"])),
            "created_at_unix": float(record["created_at"]),
            "updated_at": now_iso(float(record["updated_at"])),
            "sent_at": now_iso(float(record["sent_at"])) if record.get("sent_at") else None,
            "delivered_at": now_iso(float(record["delivered_at"])) if record.get("delivered_at") else None,
            "downloaded_at": now_iso(float(record["downloaded_at"])) if record.get("downloaded_at") else None,
            "error": record.get("error"),
            "sensitive": bool(record.get("sensitive", False)),
            "encrypted": bool(encryption),
            "encryption": encryption,
            "integrity_protected": bool(encryption),
            "filename_encrypted": bool(encryption and encryption.get("filename_encrypted")),
            "lifecycle_state": record.get("lifecycle_state", "available"),
            "available": record.get("lifecycle_state", "available") == "available"
            and not record.get("content_destroyed", False),
            "expires_at": now_iso(expires_at) if expires_at else None,
            "expires_at_unix": expires_at,
            "download_limit": download_limit,
            "download_count": download_count,
            "downloads_remaining": max(0, download_limit - download_count) if download_limit else None,
            "self_destruct": bool(record.get("self_destruct", False)),
            "destroyed_at": now_iso(float(record["destroyed_at"])) if record.get("destroyed_at") else None,
            "destroy_reason": record.get("destroy_reason"),
            "revoked_at": now_iso(float(record["revoked_at"])) if record.get("revoked_at") else None,
        }


class SecuritySettings:
    """Small local-only configuration for optional pairing-PIN protection."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = threading.RLock()
        self.pin_enabled = False
        self.pairing_pin = self._new_pin()
        self.host_encryption_public_key: dict[str, str] | None = None
        self.host_encryption_key_id: str | None = None
        self._load()

    @staticmethod
    def _new_pin() -> str:
        return f"{secrets.randbelow(1_000_000):06d}"

    def _load(self) -> None:
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            enabled = payload.get("pin_enabled", False)
            pin = str(payload.get("pairing_pin", ""))
            if isinstance(enabled, bool) and re.fullmatch(r"\d{4,6}", pin):
                self.pin_enabled = enabled
                self.pairing_pin = pin
            public_key = payload.get("host_encryption_public_key")
            if public_key:
                self.host_encryption_public_key, self.host_encryption_key_id = (
                    normalize_encryption_public_key(public_key)
                )
        except (OSError, ValueError, TypeError):
            return

    def update(self, enabled: Any, rotate: Any = False) -> dict[str, Any]:
        if not isinstance(enabled, bool) or not isinstance(rotate, bool):
            raise ValueError("Pairing PIN settings are invalid.")
        with self.lock:
            self.pin_enabled = enabled
            if rotate:
                self.pairing_pin = self._new_pin()
            self._save_locked()
            return self.public(include_pin=True)

    def public(self, include_pin: bool = False) -> dict[str, Any]:
        with self.lock:
            return {
                "pin_enabled": self.pin_enabled,
                "pairing_pin": self.pairing_pin if include_pin and self.pin_enabled else None,
                "host_encryption_public_key": self.host_encryption_public_key,
                "host_encryption_key_id": self.host_encryption_key_id,
            }

    def set_host_encryption_key(self, value: Any) -> tuple[dict[str, str], str]:
        public_key, key_id = normalize_encryption_public_key(value)
        with self.lock:
            self.host_encryption_public_key = public_key
            self.host_encryption_key_id = key_id
            self._save_locked()
        return public_key, key_id

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(
                {
                    "schema": 2,
                    "pin_enabled": self.pin_enabled,
                    "pairing_pin": self.pairing_pin,
                    "host_encryption_public_key": self.host_encryption_public_key,
                    "host_encryption_key_id": self.host_encryption_key_id,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        os.replace(temporary, self.path)
        restrict_file_permissions(self.path)


class LANShareServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        store: DeviceStore,
        lan_ip: str,
        host_name: str,
        static_dir: Path,
    ) -> None:
        super().__init__(address, handler)
        self.store = store
        self.lan_ip = lan_ip
        self.host_name = host_name
        self.static_dir = static_dir
        self.started_at = time.time()
        self.host_token = secrets.token_urlsafe(24)
        self.secure = False
        self.hsts_enabled = False
        self.cert_file: Path | None = None
        self.key_file: Path | None = None
        self.automatic_certificate = False
        self.bind_host = str(address[0])
        self.verbose = False
        self.security = SecuritySettings(store.path.parent / "security.json")
        self.activity = ActivityStore(store.path.parent / "activity.json")
        self.pair_lock = threading.RLock()
        self.pair_token = ""
        self.pair_expires_at = 0.0
        self.pair_generation = 0
        self.pin_failures: dict[str, list[float]] = {}
        self.rotate_pair_token()
        self.storage = StorageSettings(store.path.parent / "storage.json", store.path.parent / "files")
        self.transfers = TransferStore(
            store.path.parent / "transfers.json",
            store.path.parent / "files",
            self.storage,
        )
        self.activity.record(
            "system.started",
            f"LAN Share {APP_VERSION} started on the local network",
            category="system",
            severity="success",
        )
        self.lifecycle_stop = threading.Event()
        self.lifecycle_thread = threading.Thread(
            target=self._sweep_transfer_lifecycle,
            name="lan-share-lifecycle",
            daemon=True,
        )
        self.lifecycle_thread.start()

    def schema_report(self) -> dict[str, Any]:
        return {
            "current": dict(SCHEMA_VERSIONS),
            "compatible": True,
            "app_version": APP_VERSION,
        }

    def export_settings(self) -> dict[str, Any]:
        storage = self.storage.public()
        storage_keys = (
            "quota_gb",
            "minimum_free_gb",
            "retention_days",
            "auto_cleanup",
            "bandwidth_mbps",
            "duplicate_detection",
        )
        return {
            "format": SETTINGS_BACKUP_FORMAT,
            "schema": SETTINGS_BACKUP_SCHEMA,
            "app_version": APP_VERSION,
            "created_at": now_iso(time.time()),
            "settings": {
                "storage": {key: storage[key] for key in storage_keys},
                "security": {"pairing_pin_enabled": self.security.pin_enabled},
            },
            "excluded": [
                "pairing PIN",
                "session tokens",
                "browser private keys",
                "transfer records and payloads",
            ],
        }

    def restore_settings(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Settings backup must be a JSON object.")
        if payload.get("format") != SETTINGS_BACKUP_FORMAT:
            raise ValueError("This is not a LAN Share settings backup.")
        if payload.get("schema") != SETTINGS_BACKUP_SCHEMA:
            raise ValueError("This settings backup version is not supported.")
        settings = payload.get("settings")
        if not isinstance(settings, dict):
            raise ValueError("Settings backup content is missing.")
        storage = settings.get("storage")
        security = settings.get("security")
        if not isinstance(storage, dict) or not isinstance(security, dict):
            raise ValueError("Settings backup sections are invalid.")
        pin_enabled = security.get("pairing_pin_enabled")
        if not isinstance(pin_enabled, bool):
            raise ValueError("Pairing PIN backup setting is invalid.")
        restored_storage = self.storage.update(storage)
        restored_security = self.security.update(pin_enabled, rotate=pin_enabled)
        self.rotate_pair_token()
        return {
            "storage": restored_storage,
            "security": restored_security,
            "schemas": self.schema_report(),
        }

    def _certificate_report(self) -> dict[str, Any]:
        report: dict[str, Any] = {
            "configured": bool(self.cert_file),
            "automatic": self.automatic_certificate,
            "valid": False,
        }
        if not self.cert_file:
            report["message"] = "HTTPS is disabled. Remote Web Crypto transfers require HTTPS."
            return report
        if not CERTIFICATE_SUPPORT_AVAILABLE:
            report["message"] = "Certificate inspection dependency is unavailable."
            return report
        try:
            certificate = x509.load_pem_x509_certificate(self.cert_file.read_bytes())
            expiry = getattr(certificate, "not_valid_after_utc", None)
            if expiry is None:
                expiry = certificate.not_valid_after.replace(tzinfo=timezone.utc)
            remaining_days = max(0, int((expiry - datetime.now(timezone.utc)).total_seconds() // 86400))
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            is_valid = expiry > datetime.now(timezone.utc)
            report.update(
                valid=is_valid,
                subject=certificate.subject.rfc4514_string(),
                expires_at=expiry.isoformat(),
                days_remaining=remaining_days,
                names=[str(name.value) for name in san],
                fingerprint=certificate.fingerprint(hashes.SHA256()).hex().upper(),
                message="Certificate is active." if is_valid else "Certificate has expired.",
            )
        except (OSError, ValueError, x509.ExtensionNotFound) as exc:
            report["message"] = f"Certificate could not be inspected: {str(exc)[:120]}"
        return report

    def _probe_listener(self, host: str) -> dict[str, Any]:
        try:
            with socket.create_connection((host, self.server_port), timeout=1.25) as connection:
                if self.secure:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    with context.wrap_socket(connection, server_hostname=host):
                        pass
            return {"ok": True, "message": f"Listener responds at {host}:{self.server_port}."}
        except OSError as exc:
            return {"ok": False, "message": f"Cannot reach {host}:{self.server_port}: {str(exc)[:100]}"}

    def system_diagnostics(self) -> dict[str, Any]:
        storage = self.storage.public(self.transfers.transfers)
        loopback = self._probe_listener("127.0.0.1")
        lan = self._probe_listener(self.lan_ip)
        certificate = self._certificate_report()
        checks = [
            {"id": "loopback", "label": "Local listener", **loopback},
            {"id": "lan", "label": "LAN listener", **lan},
            {
                "id": "firewall",
                "label": "Private-network access",
                "ok": bool(lan["ok"] and self.bind_host not in {"127.0.0.1", "::1", "localhost"}),
                "message": "The host is bound for LAN access. If another device still fails, allow LAN Share through the private-network firewall."
                if lan["ok"] and self.bind_host not in {"127.0.0.1", "::1", "localhost"}
                else "LAN access is not reachable locally. Bind to 0.0.0.0 and verify the private-network firewall rule.",
            },
            {
                "id": "https",
                "label": "HTTPS",
                "ok": self.secure,
                "message": "HTTPS is enabled." if self.secure else "HTTPS is disabled; use it only for local diagnostics.",
            },
            {
                "id": "certificate",
                "label": "Certificate",
                "ok": bool(certificate.get("valid")),
                "message": certificate.get("message", "Certificate status is unavailable."),
            },
            {
                "id": "disk",
                "label": "Disk reserve",
                "ok": int(storage["free_bytes"]) > int(storage["minimum_free_bytes"]),
                "message": "Configured free-space reserve is available."
                if int(storage["free_bytes"]) > int(storage["minimum_free_bytes"])
                else "Free space is below the configured safety reserve.",
            },
            {
                "id": "dependencies",
                "label": "Runtime dependencies",
                "ok": QR_AVAILABLE and CERTIFICATE_SUPPORT_AVAILABLE,
                "message": "QR and cryptography dependencies are available."
                if QR_AVAILABLE and CERTIFICATE_SUPPORT_AVAILABLE
                else "Install requirements.txt to restore missing runtime dependencies.",
            },
        ]
        return {
            "generated_at": now_iso(time.time()),
            "app": {"name": APP_NAME, "version": APP_VERSION, "uptime_seconds": int(time.time() - self.started_at)},
            "runtime": {
                "platform": platform.platform(),
                "python": platform.python_version(),
                "frozen": bool(getattr(sys, "frozen", False)),
                "tray_available": TRAY_AVAILABLE,
            },
            "network": {
                "bind_host": self.bind_host,
                "port": self.server_port,
                "lan_ip": self.lan_ip,
                "public_url": self.public_url,
                "secure": self.secure,
                "hsts": self.hsts_enabled,
            },
            "certificate": certificate,
            "storage": storage,
            "schemas": self.schema_report(),
            "checks": checks,
            "healthy": all(check["ok"] for check in checks),
        }

    def _sweep_transfer_lifecycle(self) -> None:
        while not self.lifecycle_stop.wait(15):
            self.transfers.purge_expired()
            self.transfers.apply_retention()

    def server_close(self) -> None:
        self.lifecycle_stop.set()
        if self.lifecycle_thread.is_alive() and threading.current_thread() is not self.lifecycle_thread:
            self.lifecycle_thread.join(timeout=1)
        super().server_close()

    @property
    def public_url(self) -> str:
        scheme = "https" if self.secure else "http"
        return f"{scheme}://{self.lan_ip}:{self.server_port}"

    @property
    def pair_url(self) -> str:
        self.ensure_pair_token()
        return f"{self.public_url}/?pair={self.pair_token}"

    def ensure_pair_token(self) -> None:
        with self.pair_lock:
            if time.time() >= self.pair_expires_at:
                self.rotate_pair_token()

    def rotate_pair_token(self) -> dict[str, Any]:
        with self.pair_lock:
            self.pair_token = secrets.token_urlsafe(18)
            self.pair_expires_at = time.time() + PAIR_TOKEN_SECONDS
            self.pair_generation += 1
            return self.pairing_info()

    def pairing_info(self) -> dict[str, Any]:
        self.ensure_pair_token()
        return {
            "pair_url": f"{self.public_url}/?pair={self.pair_token}",
            "pair_expires_at": now_iso(self.pair_expires_at),
            "pair_expires_at_unix": self.pair_expires_at,
            "pair_generation": self.pair_generation,
        }

    def pair_token_valid(self, value: Any) -> bool:
        self.ensure_pair_token()
        return isinstance(value, str) and secrets.compare_digest(value, self.pair_token)

    def consume_pair_token(self, value: Any) -> None:
        with self.pair_lock:
            self.ensure_pair_token()
            if not isinstance(value, str) or not secrets.compare_digest(value, self.pair_token):
                raise AuthenticationError("Pairing link is invalid or expired. Scan the current host QR code.")
            self.rotate_pair_token()

    def verify_pairing_pin(self, ip: str, supplied: Any) -> None:
        if not self.security.pin_enabled:
            return
        timestamp = time.time()
        attempts = [
            attempt
            for attempt in self.pin_failures.get(ip, [])
            if timestamp - attempt < PIN_ATTEMPT_WINDOW_SECONDS
        ]
        self.pin_failures[ip] = attempts
        if len(attempts) >= PIN_ATTEMPT_LIMIT:
            raise RateLimitError("Too many incorrect PIN attempts. Wait one minute and try again.")
        if not isinstance(supplied, str) or not secrets.compare_digest(
            supplied, self.security.pairing_pin
        ):
            attempts.append(timestamp)
            raise AuthenticationError("Pairing PIN is incorrect.")
        self.pin_failures.pop(ip, None)

    def host_device(self) -> dict[str, Any]:
        timestamp = time.time()
        return {
            "id": HOST_DEVICE_ID,
            "name": self.host_name,
            "type": "desktop",
            "ip": self.lan_ip,
            "online": True,
            "registered_at": now_iso(self.started_at),
            "last_seen": now_iso(timestamp),
            "last_seen_unix": timestamp,
            "paired_via_qr": False,
            "is_host": True,
            "permission": "full",
            "capabilities": permission_capabilities("full"),
            "revoked": False,
            "revoked_at": None,
            "trust_state": "trusted",
            "trusted": True,
            "approved_at": now_iso(self.started_at),
            "session_expires_at": None,
            "encryption_public_key": self.security.host_encryption_public_key,
            "encryption_key_id": self.security.host_encryption_key_id,
            "encryption_ready": bool(self.security.host_encryption_public_key),
        }

    def resolve_device(self, device_id: Any) -> dict[str, Any] | None:
        if device_id == HOST_DEVICE_ID:
            return self.host_device()
        return self.store.get(device_id)

    def require_device(self, device_id: Any) -> dict[str, Any]:
        device = self.resolve_device(device_id)
        if device is None:
            raise KeyError("Device is not registered.")
        if device.get("trust_state") == "revoked":
            raise PermissionError("Device access has been revoked by the host.")
        if device.get("trust_state") != "trusted":
            raise PermissionError("This device is waiting for host approval.")
        return device

    @staticmethod
    def require_capability(device: dict[str, Any], capability: str) -> None:
        if not device.get("capabilities", {}).get(capability, False):
            if capability == "can_upload":
                raise PermissionError("This device is View only and cannot send files.")
            raise PermissionError("This device is Upload only and cannot receive or download files.")

    def recipients_for(self, device_id: str) -> list[dict[str, Any]]:
        sender = self.require_device(device_id)
        self.require_capability(sender, "can_upload")
        candidates = [self.host_device(), *self.store.list_devices()]
        return [
            device
            for device in candidates
            if device["id"] != device_id
            and device.get("trust_state") == "trusted"
            and device.get("capabilities", {}).get("can_view", False)
        ]

    def transfers_for(self, device_id: str) -> list[dict[str, Any]]:
        device = self.require_device(device_id)
        transfers = self.transfers.list_for(device_id)
        if not device["capabilities"]["can_view"]:
            transfers = [transfer for transfer in transfers if transfer["direction"] == "outgoing"]
        if not device["capabilities"]["can_upload"]:
            transfers = [transfer for transfer in transfers if transfer["direction"] == "incoming"]
        return transfers


class LANShareHandler(BaseHTTPRequestHandler):
    server: LANShareServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'",
        )
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if self.server.hsts_enabled:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        routes = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/styles.css": ("styles.css", "text/css; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
        }
        if parsed.path in routes:
            filename, content_type = routes[parsed.path]
            self._serve_static(filename, content_type)
            return
        if parsed.path == "/api/bootstrap":
            self._bootstrap(parsed)
            return
        if parsed.path == "/api/status":
            self._status()
            return
        if parsed.path == "/api/devices":
            try:
                self._require_host_admin()
                self._json(HTTPStatus.OK, {"devices": self.server.store.list_devices()})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        if parsed.path == "/api/activity":
            try:
                self._require_host_admin()
                raw_limit = parse_qs(parsed.query).get("limit", ["250"])[0]
                limit = int(raw_limit)
                events = self.server.activity.list_events(limit)
                self._json(
                    HTTPStatus.OK,
                    {
                        "events": events,
                        "summary": {
                            "total": len(events),
                            "transfers": sum(1 for event in events if event.get("category") == "transfer"),
                            "devices": sum(1 for event in events if event.get("category") == "device"),
                            "security": sum(1 for event in events if event.get("category") == "security"),
                        },
                    },
                )
            except (TypeError, ValueError):
                self._json(HTTPStatus.BAD_REQUEST, {"error": "Activity limit is invalid."})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        if parsed.path == "/api/devices/me":
            try:
                device_id = parse_qs(parsed.query).get("device_id", [""])[0]
                device = self._require_actor(device_id)
                self._json(HTTPStatus.OK, {"device": device})
            except AuthenticationError as exc:
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        if parsed.path == "/api/pairing/status":
            try:
                device, session_token = self.server.store.pairing_status(self._pending_token())
                headers: list[tuple[str, str]] = []
                if session_token:
                    headers.append(("Set-Cookie", self._cookie("lan_share_session", session_token, SESSION_SECONDS)))
                    headers.append(("Set-Cookie", self._cookie("lan_share_pending", "", 0)))
                self._json(
                    HTTPStatus.OK,
                    {"device": device, "approved": bool(session_token)},
                    extra_headers=headers,
                )
            except AuthenticationError as exc:
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        if parsed.path == "/api/recipients":
            try:
                device_id = parse_qs(parsed.query).get("device_id", [""])[0]
                self._require_actor(device_id)
                self._json(HTTPStatus.OK, {"recipients": self.server.recipients_for(device_id)})
            except (ValueError, KeyError) as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc).strip("'")})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            except AuthenticationError as exc:
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            return
        if parsed.path == "/api/transfers":
            try:
                device_id = parse_qs(parsed.query).get("device_id", [""])[0]
                self._require_actor(device_id)
                self._json(HTTPStatus.OK, {"transfers": self.server.transfers_for(device_id)})
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except KeyError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            except AuthenticationError as exc:
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            return
        if parsed.path == "/api/storage":
            try:
                self._require_host_admin()
                self._json(
                    HTTPStatus.OK,
                    {"storage": self.server.transfers.storage_summary()},
                )
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        if parsed.path == "/api/system/diagnostics":
            try:
                self._require_host_admin()
                self._json(HTTPStatus.OK, {"diagnostics": self.server.system_diagnostics()})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        if parsed.path == "/api/system/settings-backup":
            try:
                self._require_host_admin()
                self._json(HTTPStatus.OK, {"backup": self.server.export_settings()})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            return
        upload_status_match = re.fullmatch(
            r"/api/transfers/([0-9a-f-]+)/upload-status", parsed.path
        )
        if upload_status_match:
            try:
                device_id = parse_qs(parsed.query).get("device_id", [""])[0]
                self._require_actor(device_id)
                self._json(
                    HTTPStatus.OK,
                    self.server.transfers.upload_status(upload_status_match.group(1), device_id),
                )
            except AuthenticationError as exc:
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except KeyError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
            return
        download_match = re.fullmatch(r"/api/transfers/([0-9a-f-]+)/download", parsed.path)
        if download_match:
            try:
                device_id = parse_qs(parsed.query).get("device_id", [""])[0]
                self._require_actor(device_id)
                self._download_transfer(download_match.group(1), device_id)
            except AuthenticationError as exc:
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            except PermissionError as exc:
                self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            except TransferUnavailableError as exc:
                self._json(HTTPStatus.GONE, {"error": str(exc)})
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except CorruptionError as exc:
                self._json(HTTPStatus.CONFLICT, {"error": str(exc)})
            except (KeyError, FileNotFoundError) as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
            return
        if parsed.path == "/api/qr.svg":
            if not self._is_loopback():
                self._json(HTTPStatus.FORBIDDEN, {"error": "Pairing QR is available only on the host dashboard."})
            else:
                self._qr_svg()
            return
        if parsed.path == "/health":
            self._json(HTTPStatus.OK, {"ok": True, "version": APP_VERSION})
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            self._validate_request_origin()
            payload = self._read_json()
            permission_match = re.fullmatch(r"/api/devices/([0-9a-f-]+)/permission", parsed.path)
            revoke_match = re.fullmatch(r"/api/devices/([0-9a-f-]+)/revoke", parsed.path)
            approve_match = re.fullmatch(r"/api/devices/([0-9a-f-]+)/approve", parsed.path)
            if parsed.path == "/api/activity/clear":
                self._require_host_admin()
                cleared = self.server.activity.clear()
                self._json(HTTPStatus.OK, {"ok": True, "cleared": cleared})
            elif parsed.path == "/api/system/settings-restore":
                self._require_host_admin()
                restored = self.server.restore_settings(payload.get("backup"))
                self.server.activity.record(
                    "system.settings_restored",
                    "Host settings restored from a validated backup",
                    category="system",
                    severity="warning",
                )
                self._json(HTTPStatus.OK, {"ok": True, **restored, **self.server.pairing_info()})
            elif parsed.path == "/api/transfers/clear":
                self._require_host_admin()
                scope = payload.get("scope")
                deleted = self.server.transfers.clear_history(scope)
                self.server.activity.record(
                    "transfer.history_cleared",
                    f"{len(deleted)} transfer records cleared ({scope})",
                    category="transfer",
                    severity="warning",
                )
                self._json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "deleted": len(deleted),
                        "deleted_ids": [row["id"] for row in deleted],
                        "scope": scope,
                    },
                )
            elif permission_match:
                self._require_host_admin()
                device = self.server.store.set_permission(
                    permission_match.group(1), payload.get("permission")
                )
                self.server.activity.record(
                    "device.permission",
                    f"{device['name']} permission changed to {device['permission']}",
                    category="device",
                    severity="warning",
                    target_id=device["id"],
                )
                self._json(HTTPStatus.OK, {"device": device})
            elif revoke_match:
                self._require_host_admin()
                device = self.server.store.set_revoked(
                    revoke_match.group(1), payload.get("revoked")
                )
                self.server.activity.record(
                    "device.revoked" if device["revoked"] else "device.restored",
                    f"{device['name']} {'access revoked' if device['revoked'] else 'returned to secure pairing'}",
                    category="security",
                    severity="danger" if device["revoked"] else "warning",
                    target_id=device["id"],
                )
                self._json(HTTPStatus.OK, {"device": device})
            elif approve_match:
                self._require_host_admin()
                device = self.server.store.approve(approve_match.group(1))
                self.server.activity.record(
                    "device.approved",
                    f"{device['name']} approved as a trusted device",
                    category="security",
                    severity="success",
                    target_id=device["id"],
                )
                self._json(HTTPStatus.OK, {"device": device})
            elif parsed.path == "/api/security/pairing-pin":
                self._require_host_admin()
                security = self.server.security.update(
                    payload.get("enabled"), payload.get("rotate", False)
                )
                self.server.rotate_pair_token()
                self.server.activity.record(
                    "security.pairing_pin",
                    f"Pairing PIN {'enabled' if security['pin_enabled'] else 'disabled'}",
                    category="security",
                    severity="warning",
                )
                self._json(HTTPStatus.OK, {"security": security, **self.server.pairing_info()})
            elif parsed.path == "/api/security/pairing-link":
                self._require_host_admin()
                pairing = self.server.rotate_pair_token()
                self.server.activity.record(
                    "security.pairing_link",
                    "Single-use pairing link rotated",
                    category="security",
                )
                self._json(HTTPStatus.OK, pairing)
            elif parsed.path == "/api/storage/settings":
                self._require_host_admin()
                storage = self.server.storage.update(payload)
                cleaned = self.server.transfers.apply_retention()
                self.server.activity.record(
                    "storage.settings",
                    "Storage and retention controls updated",
                    category="storage",
                )
                self._json(
                    HTTPStatus.OK,
                    {
                        "storage": self.server.transfers.storage_summary(),
                        "cleaned_transfers": cleaned,
                    },
                )
            elif parsed.path == "/api/storage/diagnostics":
                self._require_host_admin()
                self._json(HTTPStatus.OK, {"diagnostics": self.server.transfers.diagnostics()})
            elif parsed.path == "/api/devices/register":
                self._register(payload)
            elif parsed.path == "/api/devices/encryption-key":
                actor = self._require_actor(payload.get("device_id"))
                if actor["id"] == HOST_DEVICE_ID:
                    self.server.security.set_host_encryption_key(payload.get("public_key"))
                    device = self.server.host_device()
                else:
                    device = self.server.store.set_encryption_key(
                        actor["id"], payload.get("public_key")
                    )
                self._json(HTTPStatus.OK, {"device": device})
            elif parsed.path == "/api/devices/heartbeat":
                self._require_actor(payload.get("device_id"))
                device = self.server.store.heartbeat(
                    payload.get("device_id"), payload.get("tab_id"), self._client_ip()
                )
                self.server.store.refresh_session(device["id"])
                self._json(
                    HTTPStatus.OK,
                    {"device": device},
                    extra_headers=[
                        (
                            "Set-Cookie",
                            self._cookie("lan_share_session", self._session_token(), SESSION_SECONDS),
                        )
                    ],
                )
            elif parsed.path == "/api/devices/name":
                self._require_actor(payload.get("device_id"))
                device = self.server.store.rename(payload.get("device_id"), payload.get("name"))
                self.server.activity.record(
                    "device.renamed",
                    f"Device renamed to {device['name']}",
                    category="device",
                    actor_id=device["id"],
                    target_id=device["id"],
                )
                self._json(HTTPStatus.OK, {"device": device})
            elif parsed.path == "/api/devices/goodbye":
                self._require_actor(payload.get("device_id"))
                self.server.store.goodbye(payload.get("device_id"), payload.get("tab_id"))
                self._json(HTTPStatus.OK, {"ok": True})
            elif parsed.path == "/api/transfers":
                sender = self._require_actor(payload.get("sender_id"))
                recipient = self.server.require_device(payload.get("recipient_id"))
                self.server.require_capability(sender, "can_upload")
                self.server.require_capability(recipient, "can_view")
                transfer, recovery = self.server.transfers.prepare(
                    sender,
                    recipient,
                    payload.get("filename"),
                    payload.get("size"),
                    payload.get("content_type"),
                    payload.get("sensitive", False),
                    payload.get("encryption"),
                    payload.get("lifecycle"),
                    payload.get("dedup_token"),
                )
                self.server.activity.record(
                    f"transfer.{recovery}",
                    f"Transfer {recovery}: {sender['name']} to {recipient['name']}",
                    category="transfer",
                    severity="success" if recovery == "duplicate" else "info",
                    actor_id=sender["id"],
                    target_id=recipient["id"],
                    transfer_id=transfer["id"],
                    dedupe_key=f"transfer:{transfer['id']}:{recovery}",
                )
                self._json(
                    HTTPStatus.CREATED if recovery == "created" else HTTPStatus.OK,
                    {"transfer": transfer, "recovery": recovery},
                )
            else:
                pause_match = re.fullmatch(r"/api/transfers/([0-9a-f-]+)/pause", parsed.path)
                if pause_match:
                    self._require_actor(payload.get("device_id"))
                    transfer = self.server.transfers.pause_upload(
                        pause_match.group(1), payload.get("device_id")
                    )
                    self._json(HTTPStatus.OK, {"transfer": transfer})
                    return
                session_complete_match = re.fullmatch(
                    r"/api/transfers/([0-9a-f-]+)/download-session/complete", parsed.path
                )
                if session_complete_match:
                    device = self._require_actor(payload.get("device_id"))
                    self.server.require_capability(device, "can_view")
                    transfer = self.server.transfers.complete_download_session(
                        session_complete_match.group(1),
                        payload.get("device_id"),
                        payload.get("token"),
                    )
                    self.server.activity.record(
                        "transfer.downloaded",
                        f"Transfer downloaded by {device['name']}",
                        category="transfer",
                        severity="success",
                        actor_id=device["id"],
                        transfer_id=transfer["id"],
                        dedupe_key=f"transfer:{transfer['id']}:downloaded",
                    )
                    self._json(HTTPStatus.OK, {"transfer": transfer})
                    return
                session_match = re.fullmatch(
                    r"/api/transfers/([0-9a-f-]+)/download-session", parsed.path
                )
                if session_match:
                    device = self._require_actor(payload.get("device_id"))
                    self.server.require_capability(device, "can_view")
                    session = self.server.transfers.start_download_session(
                        session_match.group(1),
                        payload.get("device_id"),
                        payload.get("token"),
                    )
                    self._json(HTTPStatus.OK, {"session": session})
                    return
                sensitive_match = re.fullmatch(r"/api/transfers/([0-9a-f-]+)/sensitive", parsed.path)
                if sensitive_match:
                    self._require_actor(payload.get("device_id"))
                    transfer = self.server.transfers.set_sensitive(
                        sensitive_match.group(1),
                        payload.get("device_id"),
                        payload.get("sensitive"),
                    )
                    self._json(HTTPStatus.OK, {"transfer": transfer})
                    return
                transfer_revoke_match = re.fullmatch(
                    r"/api/transfers/([0-9a-f-]+)/revoke", parsed.path
                )
                if transfer_revoke_match:
                    actor = self._require_actor(payload.get("device_id"))
                    transfer = self.server.transfers.revoke(
                        transfer_revoke_match.group(1), payload.get("device_id")
                    )
                    self.server.activity.record(
                        "transfer.revoked",
                        f"Transfer access revoked by {actor['name']}",
                        category="security",
                        severity="danger",
                        actor_id=actor["id"],
                        transfer_id=transfer["id"],
                        dedupe_key=f"transfer:{transfer['id']}:revoked",
                    )
                    self._json(HTTPStatus.OK, {"transfer": transfer})
                    return
                ack_match = re.fullmatch(r"/api/transfers/([0-9a-f-]+)/ack", parsed.path)
                if not ack_match:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                    return
                device = self._require_actor(payload.get("device_id"))
                self.server.require_capability(device, "can_view")
                transfer = self.server.transfers.acknowledge(
                    ack_match.group(1), payload.get("device_id"), payload.get("state")
                )
                self.server.activity.record(
                    f"transfer.{payload.get('state')}",
                    f"Transfer {payload.get('state')} by {device['name']}",
                    category="transfer",
                    severity="success",
                    actor_id=device["id"],
                    transfer_id=transfer["id"],
                    dedupe_key=f"transfer:{transfer['id']}:{payload.get('state')}",
                )
                self._json(HTTPStatus.OK, {"transfer": transfer})
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except KeyError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
        except PermissionError as exc:
            self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
        except AuthenticationError as exc:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
        except RateLimitError as exc:
            self._json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": str(exc), "retry_after_seconds": PIN_ATTEMPT_WINDOW_SECONDS},
                extra_headers={"Retry-After": str(PIN_ATTEMPT_WINDOW_SECONDS)},
            )
        except StorageLimitError as exc:
            self._json(HTTPStatus.INSUFFICIENT_STORAGE, {"error": str(exc)})
        except TransferUnavailableError as exc:
            self._json(HTTPStatus.GONE, {"error": str(exc)})
        except (ConnectionError, BrokenPipeError):
            pass

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        upload_match = re.fullmatch(r"/api/transfers/([0-9a-f-]+)/content", parsed.path)
        if not upload_match:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        try:
            self._validate_request_origin()
            try:
                content_length = int(self.headers.get("Content-Length", "-1"))
            except ValueError as exc:
                raise ValueError("Upload length is invalid.") from exc
            if content_length < 0 or content_length > MAX_TRANSFER_BYTES:
                raise ValueError("Upload length is invalid or exceeds 16 GB.")
            sender_id = self.headers.get("X-Device-ID", "")
            sender = self._require_actor(sender_id)
            self.server.require_capability(sender, "can_upload")
            part_index_header = self.headers.get("X-Chunk-Index")
            part_count_header = self.headers.get("X-Chunk-Count")
            if part_index_header is not None or part_count_header is not None:
                try:
                    part_index = int(part_index_header or "-1")
                    part_count = int(part_count_header or "-1")
                except ValueError as exc:
                    raise ValueError("Encrypted upload chunk headers are invalid.") from exc
                if content_length > ENCRYPTED_CHUNK_BYTES + AES_GCM_TAG_BYTES:
                    raise ValueError("Encrypted upload chunk is too large.")
                content = self._read_limited_body(content_length)
                transfer = self.server.transfers.receive_upload_chunk(
                    upload_match.group(1), sender_id, part_index, part_count, content
                )
            else:
                transfer = self.server.transfers.receive_upload(
                    upload_match.group(1), sender_id, self.rfile, content_length
                )
            if transfer.get("status") == "sent":
                self.server.activity.record(
                    "transfer.sent",
                    f"Transfer sent by {sender['name']}",
                    category="transfer",
                    severity="success",
                    actor_id=sender["id"],
                    transfer_id=transfer["id"],
                    dedupe_key=f"transfer:{transfer['id']}:sent",
                )
            self._json(HTTPStatus.OK, {"transfer": transfer})
        except PermissionError as exc:
            self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
        except AuthenticationError as exc:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
        except TransferUnavailableError as exc:
            self._json(HTTPStatus.GONE, {"error": str(exc)})
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except KeyError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
        except (ConnectionError, BrokenPipeError):
            pass

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        try:
            self._validate_request_origin()
            self._require_host_admin()
            device_match = re.fullmatch(r"/api/devices/([0-9a-f-]+)", parsed.path)
            transfer_match = re.fullmatch(r"/api/transfers/([0-9a-f-]+)", parsed.path)
            if device_match:
                device = self.server.store.remove(device_match.group(1))
                self.server.activity.record(
                    "device.removed",
                    f"{device['name']} permanently removed from the registry",
                    category="security",
                    severity="danger",
                    target_id=device["id"],
                )
                self._json(HTTPStatus.OK, {"ok": True, "device": device})
                return
            if transfer_match:
                transfer = self.server.transfers.delete(transfer_match.group(1))
                self.server.activity.record(
                    "transfer.deleted",
                    f"Transfer record deleted ({transfer['sender_name']} to {transfer['recipient_name']})",
                    category="transfer",
                    severity="warning",
                    transfer_id=transfer["id"],
                )
                self._json(HTTPStatus.OK, {"ok": True, "transfer": transfer})
                return
            self._json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except PermissionError as exc:
            self._json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
        except KeyError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
        except OSError as exc:
            self._json(HTTPStatus.CONFLICT, {"error": f"The item is currently in use and could not be removed: {exc}"})

    def _register(self, payload: dict[str, Any]) -> None:
        pair_token = payload.get("pair_token")
        if len(clean_device_name(payload.get("name"))) < 2:
            raise ValueError("Enter a device name with at least 2 characters.")
        if not valid_tab_id(payload.get("tab_id")):
            raise ValueError("This browser session is invalid. Refresh and try again.")
        if not self.server.pair_token_valid(pair_token):
            raise AuthenticationError("Pairing link is invalid or expired. Scan the current host QR code.")
        self.server.verify_pairing_pin(self._client_ip(), payload.get("pairing_pin"))
        cookie = self._cookies()
        cookie_device = cookie.get("lan_share_device")
        requested_id = payload.get("device_id")
        existing_id = (
            requested_id
            if cookie_device and valid_device_id(requested_id) and cookie_device.value == requested_id
            else None
        )
        self.server.consume_pair_token(pair_token)
        device, created, pending_token = self.server.store.register_pending(
            existing_id,
            payload.get("tab_id"),
            payload.get("name"),
            payload.get("device_type"),
            self._client_ip(),
            self.headers.get("User-Agent", ""),
            payload.get("encryption_public_key"),
        )
        self.server.activity.record(
            "device.pairing_requested",
            f"{device['name']} requested secure pairing",
            category="security",
            severity="warning",
            target_id=device["id"],
            dedupe_key=f"device:{device['id']}:pairing:{int(device['last_seen_unix'])}",
        )
        self._json(
            HTTPStatus.CREATED if created else HTTPStatus.OK,
            {"device": device, "created": created, "pending": True},
            extra_headers=[
                ("Set-Cookie", self._cookie("lan_share_device", device["id"], 365 * 24 * 60 * 60)),
                ("Set-Cookie", self._cookie("lan_share_pending", pending_token, PENDING_TOKEN_SECONDS)),
                ("Set-Cookie", self._cookie("lan_share_session", "", 0)),
            ],
        )

    def _bootstrap(self, parsed: Any) -> None:
        cookie = self._cookies()
        cookie_id = cookie.get("lan_share_device")
        device = self.server.store.get(cookie_id.value if cookie_id else None)
        session_authenticated = False
        if device and cookie.get("lan_share_session"):
            try:
                device = self.server.store.authenticate(
                    cookie["lan_share_session"].value, device["id"]
                )
                session_authenticated = True
            except (AuthenticationError, PermissionError):
                session_authenticated = False
        pair = parse_qs(parsed.query).get("pair", [""])[0]
        host_requested = parse_qs(parsed.query).get("host", [""])[0] == "1"
        host_token = self.server.host_token if host_requested and self._is_loopback() else None
        host_pairing = self.server.pairing_info() if host_token else {}
        self._json(
            HTTPStatus.OK,
            {
                "app": APP_NAME,
                "version": APP_VERSION,
                "host_name": self.server.host_name,
                "public_url": self.server.public_url,
                **host_pairing,
                "pair_valid": self.server.pair_token_valid(pair),
                "pin_required": self.server.security.pin_enabled,
                "known_device": device,
                "session_authenticated": session_authenticated,
                "requires_pairing": bool(device and not session_authenticated),
                "host_device": self.server.host_device(),
                "host_token": host_token,
                "security": self.server.security.public(include_pin=bool(host_token)),
                "offline_after_seconds": self.server.store.offline_after,
            },
        )

    def _status(self) -> None:
        devices = self.server.store.list_devices()
        host_admin = self._host_admin_valid()
        host_fields = self.server.pairing_info() if host_admin else {}
        self._json(
            HTTPStatus.OK,
            {
                "app": APP_NAME,
                "version": APP_VERSION,
                "host_name": self.server.host_name,
                "public_url": self.server.public_url,
                **host_fields,
                "uptime_seconds": int(time.time() - self.server.started_at),
                "online_devices": sum(1 for device in devices if device["online"]),
                "known_devices": len(devices),
                "pending_devices": sum(1 for device in devices if device["trust_state"] == "pending"),
                "trusted_devices": sum(1 for device in devices if device["trust_state"] == "trusted"),
            },
        )

    def _download_transfer(self, transfer_id: str, device_id: str) -> None:
        device = self.server.require_device(device_id)
        self.server.require_capability(device, "can_view")
        preview, preview_path = self.server.transfers.download_target(transfer_id, device_id)
        size = preview_path.stat().st_size
        start, end, partial = self._parse_range(self.headers.get("Range"), size)
        download_session = self.headers.get("X-Download-Session")
        transfer, path, reserved = self.server.transfers.begin_download(
            transfer_id, device_id, partial, download_session
        )
        if partial and transfer.get("encrypted") and download_session:
            self.server.transfers.verify_range(transfer_id, start, end, path)
            self.server.transfers.mark_download_range(
                transfer_id, device_id, download_session, start, end
            )
        content_length = max(0, end - start + 1)
        self.send_response(HTTPStatus.PARTIAL_CONTENT if partial else HTTPStatus.OK)
        self.send_header("Content-Type", transfer["content_type"])
        self.send_header("Content-Length", str(content_length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        encoded_name = quote("encrypted-payload.bin" if transfer.get("encrypted") else transfer["filename"], safe="")
        self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{encoded_name}")
        if transfer.get("encrypted"):
            self.send_header("X-LAN-Share-Encrypted", "1")
            self.send_header("X-LAN-Share-Resume", "authenticated-chunks")
        if partial:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()

        completed = False
        started_at = time.monotonic()
        transferred = 0
        try:
            with path.open("rb") as source:
                source.seek(start)
                remaining = content_length
                while remaining:
                    chunk = source.read(min(TRANSFER_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
                    transferred += len(chunk)
                    self._pace_bandwidth(started_at, transferred)
                self.wfile.flush()
                completed = remaining == 0
        except (ConnectionError, BrokenPipeError, ConnectionResetError, OSError):
            if reserved:
                self.server.transfers.cancel_download(transfer_id, device_id)
            return

        if completed and start == 0 and content_length == size and reserved:
            self.server.transfers.complete_download(transfer_id, device_id)
        elif reserved:
            self.server.transfers.cancel_download(transfer_id, device_id)

    @staticmethod
    def _parse_range(header: str | None, size: int) -> tuple[int, int, bool]:
        if not header:
            return 0, size - 1, False
        if size == 0 or not header.startswith("bytes=") or "," in header:
            raise ValueError("Requested byte range is invalid.")
        value = header[6:].strip()
        if "-" not in value:
            raise ValueError("Requested byte range is invalid.")
        start_text, end_text = value.split("-", 1)
        try:
            if not start_text:
                suffix = int(end_text)
                if suffix <= 0:
                    raise ValueError
                start = max(0, size - suffix)
                end = size - 1
            else:
                start = int(start_text)
                end = int(end_text) if end_text else size - 1
        except ValueError as exc:
            raise ValueError("Requested byte range is invalid.") from exc
        if start < 0 or end < start or start >= size:
            raise ValueError("Requested byte range is outside the file.")
        return start, min(end, size - 1), True

    def _qr_svg(self) -> None:
        if not QR_AVAILABLE:
            self._json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "QR support is not installed. Run: py -m pip install -r requirements.txt"},
            )
            return
        image = qrcode.make(
            self.server.pair_url,
            image_factory=qrcode.image.svg.SvgPathImage,
            box_size=10,
            border=3,
        )
        output = io.BytesIO()
        image.save(output)
        self._bytes(HTTPStatus.OK, output.getvalue(), "image/svg+xml", cache="no-store")

    def _serve_static(self, filename: str, content_type: str) -> None:
        path = self.server.static_dir / filename
        try:
            content = path.read_bytes()
        except OSError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Application asset is missing."})
            return
        self._bytes(HTTPStatus.OK, content, content_type, cache="no-cache")

    def _read_json(self) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip()
        if content_type != "application/json":
            raise ValueError("Expected an application/json request.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Invalid request length.") from exc
        if length <= 0 or length > MAX_JSON_BYTES:
            raise ValueError("Request body is empty or too large.")
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Request body contains invalid JSON.") from exc
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object.")
        return payload

    def _read_limited_body(self, length: int) -> bytes:
        started_at = time.monotonic()
        received = 0
        chunks: list[bytes] = []
        while received < length:
            chunk = self.rfile.read(min(64 * 1024, length - received))
            if not chunk:
                raise ConnectionError("Upload stopped before the encrypted chunk was complete.")
            chunks.append(chunk)
            received += len(chunk)
            self._pace_bandwidth(started_at, received)
        return b"".join(chunks)

    def _pace_bandwidth(self, started_at: float, transferred: int) -> None:
        limit = self.server.storage.bytes_per_second
        if not limit:
            return
        delay = transferred / limit - (time.monotonic() - started_at)
        if delay > 0:
            time.sleep(min(delay, 1.0))

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _cookies(self) -> SimpleCookie[str]:
        return SimpleCookie(self.headers.get("Cookie", ""))

    def _session_token(self) -> str:
        cookie = self._cookies().get("lan_share_session")
        return cookie.value if cookie else ""

    def _pending_token(self) -> str:
        cookie = self._cookies().get("lan_share_pending")
        return cookie.value if cookie else ""

    def _require_actor(self, device_id: Any) -> dict[str, Any]:
        if device_id == HOST_DEVICE_ID:
            self._require_host_admin()
            return self.server.host_device()
        return self.server.store.authenticate(self._session_token(), device_id)

    def _validate_request_origin(self) -> None:
        if self.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
            raise PermissionError("Cross-site requests are not allowed.")
        origin = self.headers.get("Origin")
        if not origin:
            return
        parsed = urlparse(origin)
        expected_scheme = "https" if self.server.secure else "http"
        if parsed.scheme != expected_scheme or parsed.netloc != self.headers.get("Host", ""):
            raise PermissionError("Request origin does not match this LAN Share server.")

    def _is_loopback(self) -> bool:
        return self._client_ip() in {"127.0.0.1", "::1"}

    def _host_admin_valid(self) -> bool:
        token = self.headers.get("X-Host-Token", "")
        return bool(
            self._is_loopback()
            and token
            and secrets.compare_digest(token, self.server.host_token)
        )

    def _require_host_admin(self) -> None:
        if not self._host_admin_valid():
            raise PermissionError("Only the local host dashboard can manage trusted devices.")

    def _cookie(self, name: str, value: str, max_age: int) -> str:
        cookie: SimpleCookie[str] = SimpleCookie()
        cookie[name] = value
        cookie[name]["path"] = "/"
        cookie[name]["max-age"] = max_age
        cookie[name]["samesite"] = "Strict"
        cookie[name]["httponly"] = True
        if self.server.secure:
            cookie[name]["secure"] = True
        return cookie.output(header="").strip()

    def _json(
        self,
        status: HTTPStatus,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | list[tuple[str, str]] | None = None,
    ) -> None:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        headers = list(extra_headers.items()) if isinstance(extra_headers, dict) else (extra_headers or [])
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(encoded)

    def _bytes(
        self,
        status: HTTPStatus,
        content: bytes,
        content_type: str,
        cache: str,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(content)


def create_server(
    host: str,
    port: int,
    data_dir: Path,
    lan_ip: str | None = None,
    host_name: str | None = None,
) -> LANShareServer:
    store = DeviceStore(data_dir / "devices.json")
    return LANShareServer(
        (host, port),
        LANShareHandler,
        store,
        lan_ip or detect_lan_ip(),
        host_name or platform.node() or "This computer",
        resource_path("static"),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="LAN Share v3.7.1 production-hardened private LAN transfers")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Listening port (default: 8000)")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir())
    parser.add_argument("--no-browser", action="store_true", help="Do not open the host dashboard")
    parser.add_argument("--verbose", action="store_true", help="Show HTTP request logs")
    parser.add_argument("--tray", action="store_true", help="Run with Windows system-tray controls")
    parser.add_argument("--cert-file", type=Path, help="TLS certificate PEM for optional HTTPS")
    parser.add_argument("--key-file", type=Path, help="TLS private-key PEM for optional HTTPS")
    parser.add_argument(
        "--http",
        action="store_true",
        help="Disable HTTPS (remote browsers cannot send new encrypted transfers)",
    )
    return parser.parse_args(argv)


def run_system_tray(server: LANShareServer, dashboard_url: str) -> None:
    """Run the HTTP server behind a small optional desktop tray controller."""
    if not TRAY_AVAILABLE:
        raise RuntimeError("System-tray support is not installed. Install requirements-build.txt.")

    image = Image.new("RGBA", (64, 64), (15, 23, 42, 255))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((7, 7, 57, 57), radius=14, fill=(91, 140, 255, 255))
    draw.ellipse((15, 25, 27, 37), fill=(255, 255, 255, 255))
    draw.ellipse((37, 25, 49, 37), fill=(255, 255, 255, 255))
    draw.rounded_rectangle((23, 29, 41, 33), radius=2, fill=(255, 255, 255, 255))

    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.35),
        name="lan-share-http",
        daemon=True,
    )

    def open_dashboard(_icon: Any = None, _item: Any = None) -> None:
        webbrowser.open(dashboard_url)

    def open_pairing(_icon: Any = None, _item: Any = None) -> None:
        webbrowser.open(server.pair_url)

    def stop_server(icon: Any, _item: Any = None) -> None:
        server.shutdown()
        icon.stop()

    icon = pystray.Icon(
        "LANShare",
        image,
        f"{APP_NAME} {APP_VERSION}",
        menu=pystray.Menu(
            pystray.MenuItem("Open dashboard", open_dashboard, default=True),
            pystray.MenuItem("Open pairing page", open_pairing),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Stop LAN Share", stop_server),
        ),
    )
    thread.start()
    try:
        icon.run()
    finally:
        if thread.is_alive():
            server.shutdown()
        thread.join(timeout=3)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not QR_AVAILABLE:
        print("LAN Share needs its QR dependency. Run:")
        print("  py -m pip install -r requirements.txt")
        return 2

    if bool(args.cert_file) != bool(args.key_file):
        print("Use --cert-file and --key-file together to enable HTTPS.")
        return 2
    if args.http and args.cert_file:
        print("Use either --http or a certificate pair, not both.")
        return 2
    tray_requested = bool(args.tray or (getattr(sys, "frozen", False) and sys.platform == "win32"))
    if tray_requested and not TRAY_AVAILABLE:
        print("System-tray support is unavailable. Install requirements-build.txt or omit --tray.")
        return 2

    lan_ip = detect_lan_ip()
    host_name = platform.node() or "This computer"
    cert_file = args.cert_file
    key_file = args.key_file
    automatic_certificate = False
    if not args.http and not cert_file:
        try:
            cert_file, key_file = ensure_local_certificate(args.data_dir, lan_ip, host_name)
            automatic_certificate = True
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Could not prepare LAN Share HTTPS: {exc}")
            print("Install requirements.txt, or use --http for diagnostics only.")
            return 2

    try:
        server = create_server(
            args.host, args.port, args.data_dir, lan_ip=lan_ip, host_name=host_name
        )
    except OSError as exc:
        print(f"Could not start LAN Share on port {args.port}: {exc}")
        return 1
    if cert_file and key_file:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_file, key_file)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.secure = True
            server.hsts_enabled = not automatic_certificate
        except (OSError, ssl.SSLError) as exc:
            print(f"Could not enable HTTPS: {exc}")
            server.server_close()
            return 2
    server.cert_file = Path(cert_file) if cert_file else None
    server.key_file = Path(key_file) if key_file else None
    server.automatic_certificate = automatic_certificate
    server.verbose = args.verbose
    scheme = "https" if server.secure else "http"
    host_dashboard = f"{scheme}://127.0.0.1:{server.server_port}/?host=1"

    print()
    print(f"  {APP_NAME} v{APP_VERSION} is ready")
    print(f"  Host dashboard: {host_dashboard}")
    print(f"  Phone pairing:  {server.pair_url}")
    if automatic_certificate:
        print("  First connection: accept the persistent LAN Share local certificate in each browser.")
    print("  Keep this window open. Press Ctrl+C to stop.")
    print()

    if not args.no_browser:
        threading.Timer(0.7, lambda: webbrowser.open(host_dashboard)).start()

    try:
        if tray_requested:
            run_system_tray(server, host_dashboard)
        else:
            server.serve_forever(poll_interval=0.35)
    except KeyboardInterrupt:
        print("\nStopping LAN Share…")
    finally:
        server.store.flush()
        server.transfers.flush()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
