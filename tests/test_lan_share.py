from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import lan_share


def test_public_key(x: str = "A", y: str = "B") -> dict[str, str]:
    return {"kty": "EC", "crv": "P-256", "x": x * 43, "y": y * 43}


def encryption_package(
    sender: dict,
    recipient: dict,
    original_size: int,
    filename_encrypted: bool = True,
) -> tuple[int, dict]:
    chunk_count = max(1, (original_size + lan_share.ENCRYPTED_CHUNK_BYTES - 1) // lan_share.ENCRYPTED_CHUNK_BYTES)
    ciphertext_size = original_size + chunk_count * lan_share.AES_GCM_TAG_BYTES
    envelopes = {}
    for index, participant in enumerate((sender, recipient)):
        envelopes[participant["id"]] = {
            "recipient_key_id": participant["encryption_key_id"],
            "ephemeral_public_key": test_public_key("E", "F"),
            "wrap_iv": "I" * 16,
            "wrapped_key": ("K" if index == 0 else "L") * 64,
        }
    return ciphertext_size, {
        "version": 1,
        "algorithm": "ECDH-P256+A256GCM-CHUNKED",
        "original_size": original_size,
        "chunk_size": lan_share.ENCRYPTED_CHUNK_BYTES,
        "chunk_count": chunk_count,
        "content_context": "C" * 22,
        "chunk_iv_prefix": "P" * 11,
        "metadata_iv": "M" * 16,
        "metadata_ciphertext": "D" * 44,
        "filename_encrypted": filename_encrypted,
        "envelopes": envelopes,
    }


def create_uploaded_transfer(
    store: lan_share.TransferStore,
    sender: dict,
    recipient: dict,
    filename: str,
    plaintext: bytes,
    *,
    filename_encrypted: bool = False,
    sensitive: bool = False,
    lifecycle: dict | None = None,
) -> tuple[dict, bytes]:
    ciphertext_size, encryption = encryption_package(
        sender, recipient, len(plaintext), filename_encrypted
    )
    transfer = store.create(
        sender,
        recipient,
        filename,
        ciphertext_size,
        "application/octet-stream",
        sensitive,
        encryption,
        lifecycle or {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
    )
    ciphertext = plaintext + b"T" * lan_share.AES_GCM_TAG_BYTES
    sent = store.receive_upload_chunk(
        transfer["id"], sender["id"], 0, 1, ciphertext
    )
    return sent, ciphertext


def encrypted_http_payload(
    sender: dict,
    recipient: dict,
    filename: str,
    plaintext: bytes,
    *,
    filename_encrypted: bool = False,
    lifecycle: dict | None = None,
) -> tuple[dict, bytes]:
    ciphertext_size, encryption = encryption_package(
        sender, recipient, len(plaintext), filename_encrypted
    )
    return {
        "sender_id": sender["id"],
        "recipient_id": recipient["id"],
        "filename": "Encrypted file" if filename_encrypted else filename,
        "size": ciphertext_size,
        "content_type": "application/octet-stream",
        "encryption": encryption,
        "lifecycle": lifecycle
        or {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
    }, plaintext + b"T" * lan_share.AES_GCM_TAG_BYTES


def register_trusted(
    store: lan_share.DeviceStore,
    device_id: str | None,
    tab_id: str,
    name: str,
    device_type: str,
    ip: str,
) -> tuple[dict, bool, str]:
    pending, created, pending_token = store.register_pending(
        device_id, tab_id, name, device_type, ip, "Test Browser", test_public_key()
    )
    store.approve(pending["id"])
    trusted, session_token = store.pairing_status(pending_token)
    assert session_token is not None
    return trusted, created, session_token


class DeviceStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "devices.json"
        self.store = lan_share.DeviceStore(self.path, offline_after=20)

    def test_returning_device_updates_one_stable_record(self) -> None:
        first, created, session = register_trusted(
            self.store, None, "tab-first-0001", "Rifat's Phone", "mobile", "192.168.1.20"
        )
        self.assertTrue(created)
        self.store.authenticate(session, first["id"])
        second = self.store.rename(first["id"], "Rifat's Phone Renamed")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual("Rifat's Phone Renamed", second["name"])
        self.assertTrue(second["paired_via_qr"])
        self.assertEqual("trusted", second["trust_state"])
        self.assertEqual(1, len(self.store.list_devices()))

    def test_device_can_be_permanently_removed(self) -> None:
        device, _created, session = register_trusted(
            self.store, None, "remove-tab-001", "Old Phone", "mobile", "192.168.1.31"
        )
        removed = self.store.remove(device["id"])
        self.assertEqual("Old Phone", removed["name"])
        self.assertIsNone(self.store.get(device["id"]))
        with self.assertRaises(lan_share.AuthenticationError):
            self.store.authenticate(session, device["id"])

    def test_multiple_tabs_share_presence(self) -> None:
        device, _, _session = register_trusted(
            self.store, None, "tab-one-0001", "Tablet", "tablet", "10.0.0.9"
        )
        self.store.heartbeat(device["id"], "tab-one-0001", "10.0.0.9")
        self.store.heartbeat(device["id"], "tab-two-0002", "10.0.0.9")
        self.store.goodbye(device["id"], "tab-one-0001")
        self.assertTrue(self.store.get(device["id"])["online"])
        self.store.goodbye(device["id"], "tab-two-0002")
        self.assertFalse(self.store.get(device["id"])["online"])

    def test_registration_and_auth_persist_but_presence_does_not(self) -> None:
        device, _, session = register_trusted(
            self.store, None, "tab-persist-01", "Office Laptop", "desktop", "10.0.0.8"
        )
        reloaded = lan_share.DeviceStore(self.path)
        restored = reloaded.get(device["id"])
        self.assertEqual("Office Laptop", restored["name"])
        self.assertFalse(restored["online"])
        self.assertEqual(device["id"], reloaded.authenticate(session, device["id"])["id"])

    def test_invalid_name_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.register_pending(
                None, "tab-invalid-01", " ", "mobile", "127.0.0.1", "Browser", test_public_key()
            )

    def test_pending_approval_issues_a_hashed_expiring_session(self) -> None:
        pending, created, pending_token = self.store.register_pending(
            None, "pending-tab-01", "New Phone", "mobile", "10.0.0.11", "Browser", test_public_key()
        )
        self.assertTrue(created)
        self.assertEqual("pending", pending["trust_state"])
        self.assertTrue(pending["pairing_request_active"])
        with self.assertRaises(lan_share.AuthenticationError):
            self.store.authenticate("not-a-session", pending["id"])

        self.store.approve(pending["id"])
        trusted, session_token = self.store.pairing_status(pending_token)
        self.assertEqual("trusted", trusted["trust_state"])
        self.assertIsNotNone(session_token)
        self.assertEqual(pending["id"], self.store.authenticate(session_token, pending["id"])["id"])
        persisted = self.path.read_text(encoding="utf-8")
        self.assertNotIn(session_token, persisted)
        self.assertIn(lan_share.token_hash(session_token), persisted)

    def test_expired_session_is_rejected(self) -> None:
        device, _, session = register_trusted(
            self.store, None, "expired-tab-01", "Old Session", "desktop", "10.0.0.12"
        )
        self.store.devices[device["id"]]["session_expires_at"] = time.time() - 1
        with self.assertRaises(lan_share.AuthenticationError):
            self.store.authenticate(session, device["id"])

    def test_v32_device_migrates_to_pending_reapproval(self) -> None:
        legacy_id = "22222222-2222-4222-8222-222222222222"
        self.path.write_text(
            json.dumps(
                {
                    "schema": 2,
                    "devices": [
                        {
                            "id": legacy_id,
                            "name": "Legacy Phone",
                            "type": "mobile",
                            "registered_at": time.time() - 100,
                            "last_seen": time.time() - 10,
                            "ip": "10.0.0.22",
                            "permission": "view",
                            "revoked": False,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        migrated = lan_share.DeviceStore(self.path).get(legacy_id)
        self.assertEqual("pending", migrated["trust_state"])
        self.assertEqual("view", migrated["permission"])
        self.assertFalse(migrated["pairing_request_active"])

    def test_v33_trusted_device_keeps_session_and_adds_encryption_key(self) -> None:
        device_id = "33333333-3333-4333-8333-333333333334"
        session = "v33-session-token"
        self.path.write_text(
            json.dumps(
                {
                    "schema": 3,
                    "devices": [
                        {
                            "id": device_id,
                            "name": "v3.3 Phone",
                            "type": "mobile",
                            "registered_at": time.time() - 100,
                            "last_seen": time.time() - 10,
                            "ip": "10.0.0.33",
                            "permission": "full",
                            "trust_state": "trusted",
                            "revoked": False,
                            "session_token_hash": lan_share.token_hash(session),
                            "session_expires_at": time.time() + 3600,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        migrated_store = lan_share.DeviceStore(self.path)
        migrated = migrated_store.authenticate(session, device_id)
        self.assertEqual("trusted", migrated["trust_state"])
        self.assertFalse(migrated["encryption_ready"])
        encrypted = migrated_store.set_encryption_key(device_id, test_public_key("Q", "R"))
        self.assertTrue(encrypted["encryption_ready"])

    def test_permission_and_revoke_are_persistent(self) -> None:
        device, _, session = register_trusted(
            self.store, None, "permission-tab01", "Permission Phone", "mobile", "10.0.0.7"
        )
        self.assertEqual("full", device["permission"])
        self.assertTrue(device["capabilities"]["can_view"])
        self.assertTrue(device["capabilities"]["can_upload"])

        view_only = self.store.set_permission(device["id"], "view")
        self.assertTrue(view_only["capabilities"]["can_view"])
        self.assertFalse(view_only["capabilities"]["can_upload"])
        revoked = self.store.set_revoked(device["id"], True)
        self.assertTrue(revoked["revoked"])
        self.assertFalse(revoked["online"])
        with self.assertRaises(PermissionError):
            self.store.heartbeat(device["id"], "permission-tab01", "10.0.0.7")
        with self.assertRaises(PermissionError):
            self.store.authenticate(session, device["id"])

        self.store.set_revoked(device["id"], False)
        restored = lan_share.DeviceStore(self.path).get(device["id"])
        self.assertEqual("view", restored["permission"])
        self.assertFalse(restored["revoked"])
        self.assertEqual("pending", restored["trust_state"])


class ActivityStoreTests(unittest.TestCase):
    def test_activity_is_persistent_bounded_deduplicated_and_clearable(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "activity.json"
            activity = lan_share.ActivityStore(path, max_events=3)
            first = activity.record("transfer.sent", "Transfer sent", category="transfer", dedupe_key="sent:1")
            repeated = activity.record("transfer.sent", "Transfer sent again", category="transfer", dedupe_key="sent:1")
            self.assertEqual(first["id"], repeated["id"])
            activity.record("device.approved", "Device approved", category="security")
            activity.record("storage.settings", "Storage changed", category="storage")
            activity.record("system.started", "Started", category="system")
            reloaded = lan_share.ActivityStore(path, max_events=3)
            self.assertEqual(3, len(reloaded.list_events()))
            self.assertEqual(3, reloaded.clear())
            self.assertEqual([], reloaded.list_events())


class TransferStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.devices = lan_share.DeviceStore(root / "devices.json")
        self.transfers = lan_share.TransferStore(root / "transfers.json", root / "files")
        self.sender, _, _ = register_trusted(
            self.devices, None, "sender-tab-001", "Sender Phone", "mobile", "10.0.0.2"
        )
        self.recipient, _, _ = register_trusted(
            self.devices, None, "recipient-tab1", "Recipient Tablet", "tablet", "10.0.0.3"
        )
        self.other, _, _ = register_trusted(
            self.devices, None, "other-tab-0001", "Other Laptop", "desktop", "10.0.0.4"
        )

    def test_transfer_is_visible_only_to_sender_and_recipient(self) -> None:
        content = b"private phase two payload"
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "notes.txt", content
        )
        sender_rows = self.transfers.list_for(self.sender["id"])
        recipient_rows = self.transfers.list_for(self.recipient["id"])
        self.assertEqual("outgoing", sender_rows[0]["direction"])
        self.assertEqual("incoming", recipient_rows[0]["direction"])
        self.assertEqual([], self.transfers.list_for(self.other["id"]))

    def test_multi_recipient_fanout_remains_independent_and_participant_only(self) -> None:
        first, _first_ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "Encrypted file", b"same source"
        )
        second, _second_ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.other, "Encrypted file", b"same source"
        )

        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(2, len(self.transfers.list_for(self.sender["id"])))
        self.assertEqual([first["id"]], [row["id"] for row in self.transfers.list_for(self.recipient["id"])])
        self.assertEqual([second["id"]], [row["id"] for row in self.transfers.list_for(self.other["id"])])
        self.assertEqual(
            {self.sender["id"], self.recipient["id"]},
            set(first["encryption"]["envelopes"]),
        )
        self.assertEqual(
            {self.sender["id"], self.other["id"]},
            set(second["encryption"]["envelopes"]),
        )

    def test_delete_and_bulk_clear_remove_records_and_ciphertext(self) -> None:
        completed, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "completed.bin", b"complete"
        )
        completed_dir = self.transfers.files_dir / completed["id"]
        deleted = self.transfers.delete(completed["id"])
        self.assertEqual(completed["id"], deleted["id"])
        self.assertFalse(completed_dir.exists())
        self.assertEqual([], self.transfers.list_for(self.sender["id"]))

        done, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "done.bin", b"done"
        )
        size, encryption = encryption_package(self.sender, self.recipient, 6)
        paused = self.transfers.create(
            self.sender,
            self.recipient,
            "paused.bin",
            size,
            "application/octet-stream",
            False,
            encryption,
            {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
        )
        self.transfers.pause_upload(paused["id"], self.sender["id"])
        failed_deleted = self.transfers.clear_history("failed")
        self.assertEqual([paused["id"]], [row["id"] for row in failed_deleted])
        self.assertEqual([done["id"]], [row["id"] for row in self.transfers.list_for(self.sender["id"])])
        self.assertEqual(1, len(self.transfers.clear_history("all")))
        self.assertEqual([], self.transfers.list_for(self.sender["id"]))

    def test_status_lifecycle_and_download_target(self) -> None:
        content = b"status lifecycle"
        sent, ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "../safe.txt", content
        )
        transfer = sent
        self.assertEqual("sent", sent["status"])
        delivered = self.transfers.acknowledge(transfer["id"], self.recipient["id"], "delivered")
        self.assertEqual("delivered", delivered["status"])
        record, path = self.transfers.download_target(transfer["id"], self.recipient["id"])
        self.assertEqual("safe.txt", record["filename"])
        self.assertEqual(ciphertext, path.read_bytes())
        downloaded = self.transfers.acknowledge(transfer["id"], self.recipient["id"], "downloaded")
        self.assertEqual("downloaded", downloaded["status"])

    def test_wrong_recipient_cannot_download(self) -> None:
        content = b"not for the third device"
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "private.bin", content
        )
        with self.assertRaises(PermissionError):
            self.transfers.download_target(transfer["id"], self.other["id"])

    def test_sensitive_flag_follows_transfer_and_is_participant_only(self) -> None:
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers,
            self.sender,
            self.recipient,
            "confidential-budget.xlsx",
            b"",
            sensitive=True,
        )
        self.assertTrue(transfer["sensitive"])
        updated = self.transfers.set_sensitive(transfer["id"], self.recipient["id"], False)
        self.assertFalse(updated["sensitive"])
        with self.assertRaises(PermissionError):
            self.transfers.set_sensitive(transfer["id"], self.other["id"], True)

    def test_encrypted_filename_is_not_stored_and_envelopes_are_participant_only(self) -> None:
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers,
            self.sender,
            self.recipient,
            "Final_Divorce_Papers.pdf",
            b"classified",
            filename_encrypted=True,
        )
        self.assertEqual("Encrypted file", transfer["filename"])
        persisted = self.transfers.path.read_text(encoding="utf-8")
        self.assertNotIn("Final_Divorce_Papers.pdf", persisted)
        self.assertEqual(
            {self.sender["id"], self.recipient["id"]},
            set(transfer["encryption"]["envelopes"]),
        )

    def test_self_destruct_erases_payload_and_key_envelopes(self) -> None:
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers,
            self.sender,
            self.recipient,
            "one-time.txt",
            b"read once",
            lifecycle={"expiry_seconds": 0, "download_limit": 0, "self_destruct": True},
        )
        _record, path, reserved = self.transfers.begin_download(
            transfer["id"], self.recipient["id"], False
        )
        self.assertTrue(reserved)
        self.assertTrue(path.is_file())
        destroyed = self.transfers.complete_download(transfer["id"], self.recipient["id"])
        self.assertEqual("destroyed", destroyed["lifecycle_state"])
        self.assertFalse(destroyed["available"])
        self.assertEqual({}, destroyed["encryption"]["envelopes"])
        self.assertFalse(path.exists())
        with self.assertRaises(lan_share.TransferUnavailableError):
            self.transfers.download_target(transfer["id"], self.recipient["id"])

    def test_sender_revoke_and_expiration_erase_ciphertext(self) -> None:
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "revoke.txt", b"secret"
        )
        revoked = self.transfers.revoke(transfer["id"], self.sender["id"])
        self.assertEqual("revoked", revoked["lifecycle_state"])
        with self.assertRaises(PermissionError):
            self.transfers.revoke(transfer["id"], self.recipient["id"])

        expiring, _ciphertext = create_uploaded_transfer(
            self.transfers,
            self.sender,
            self.recipient,
            "expires.txt",
            b"soon",
            lifecycle={"expiry_seconds": 3600, "download_limit": 0, "self_destruct": False},
        )
        self.transfers.transfers[expiring["id"]]["expires_at"] = time.time() - 1
        self.assertEqual(1, self.transfers.purge_expired())
        row = next(item for item in self.transfers.list_for(self.recipient["id"]) if item["id"] == expiring["id"])
        self.assertEqual("expired", row["lifecycle_state"])
        self.assertFalse(row["available"])

    def test_interrupted_upload_resumes_after_server_restart(self) -> None:
        original_size = lan_share.ENCRYPTED_CHUNK_BYTES + 10
        ciphertext_size, encryption = encryption_package(
            self.sender, self.recipient, original_size, True
        )
        transfer = self.transfers.create(
            self.sender,
            self.recipient,
            "Encrypted file",
            ciphertext_size,
            "application/octet-stream",
            False,
            encryption,
            {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
            "R" * 43,
        )
        first = b"A" * (lan_share.ENCRYPTED_CHUNK_BYTES + lan_share.AES_GCM_TAG_BYTES)
        second = b"B" * (10 + lan_share.AES_GCM_TAG_BYTES)
        partial = self.transfers.receive_upload_chunk(
            transfer["id"], self.sender["id"], 0, 2, first
        )
        self.assertEqual("uploading", partial["status"])
        with self.assertRaises(ValueError):
            self.transfers.receive_upload_chunk(
                transfer["id"], self.sender["id"], 0, 2, b"X" * len(first)
            )
        recovered = lan_share.TransferStore(
            self.transfers.path, self.transfers.files_dir, self.transfers.storage
        )
        status = recovered.upload_status(transfer["id"], self.sender["id"])
        self.assertEqual("paused", status["transfer"]["status"])
        self.assertEqual([0], status["uploaded_parts"])
        self.assertEqual([1], status["missing_parts"])
        idempotent = recovered.receive_upload_chunk(
            transfer["id"], self.sender["id"], 0, 2, first
        )
        self.assertEqual(1, idempotent["uploaded_chunks"])
        sent = recovered.receive_upload_chunk(
            transfer["id"], self.sender["id"], 1, 2, second
        )
        self.assertEqual("sent", sent["status"])
        self.assertEqual("verified", sent["integrity_state"])
        self.assertEqual(1, recovered.diagnostics()["verified_transfers"])

    def test_private_duplicate_token_resumes_then_skips_existing_payload(self) -> None:
        plaintext = b"same private content"
        ciphertext_size, encryption = encryption_package(
            self.sender, self.recipient, len(plaintext), True
        )
        token = "U" * 43
        created, disposition = self.transfers.prepare(
            self.sender,
            self.recipient,
            "Encrypted file",
            ciphertext_size,
            "application/octet-stream",
            False,
            encryption,
            {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
            token,
        )
        self.assertEqual("created", disposition)
        resumed, disposition = self.transfers.prepare(
            self.sender,
            self.recipient,
            "Encrypted file",
            ciphertext_size,
            "application/octet-stream",
            False,
            encryption,
            {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
            token,
        )
        self.assertEqual("resumed", disposition)
        self.assertEqual(created["id"], resumed["id"])
        ciphertext = plaintext + b"T" * lan_share.AES_GCM_TAG_BYTES
        self.transfers.receive_upload_chunk(created["id"], self.sender["id"], 0, 1, ciphertext)
        duplicate, disposition = self.transfers.prepare(
            self.sender,
            self.recipient,
            "Encrypted file",
            ciphertext_size,
            "application/octet-stream",
            False,
            encryption,
            {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
            token,
        )
        self.assertEqual("duplicate", disposition)
        self.assertEqual(created["id"], duplicate["id"])

    def test_ciphertext_corruption_is_diagnosed_before_resumable_download(self) -> None:
        transfer, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "integrity.bin", b"protected"
        )
        _record, path = self.transfers.download_target(transfer["id"], self.recipient["id"])
        content = bytearray(path.read_bytes())
        content[0] ^= 1
        path.write_bytes(content)
        diagnostics = self.transfers.diagnostics()
        self.assertEqual(1, diagnostics["corrupt_transfers"])
        with self.assertRaises(lan_share.CorruptionError):
            self.transfers.verify_range(transfer["id"], 0, len(content) - 1, path)

    def test_protected_chunk_session_resumes_and_completes_once(self) -> None:
        transfer, ciphertext = create_uploaded_transfer(
            self.transfers,
            self.sender,
            self.recipient,
            "one-session.bin",
            b"download once",
            lifecycle={"expiry_seconds": 0, "download_limit": 1, "self_destruct": False},
        )
        session = self.transfers.start_download_session(
            transfer["id"], self.recipient["id"]
        )
        token = session["token"]
        _record, path, reserved = self.transfers.begin_download(
            transfer["id"], self.recipient["id"], True, token
        )
        self.assertFalse(reserved)
        self.transfers.verify_range(transfer["id"], 0, len(ciphertext) - 1, path)
        self.transfers.mark_download_range(
            transfer["id"], self.recipient["id"], token, 0, len(ciphertext) - 1
        )
        completed = self.transfers.complete_download_session(
            transfer["id"], self.recipient["id"], token
        )
        self.assertEqual("destroyed", completed["lifecycle_state"])
        repeated = self.transfers.complete_download_session(
            transfer["id"], self.recipient["id"], token
        )
        self.assertEqual(1, repeated["download_count"])

    def test_storage_quota_and_retention_cleanup(self) -> None:
        self.transfers.storage.update(
            {
                "quota_gb": 5,
                "minimum_free_gb": 0,
                "retention_days": 1,
                "auto_cleanup": True,
                "bandwidth_mbps": 0,
                "duplicate_detection": True,
            }
        )
        oversized = 6 * 1024**3
        ciphertext_size, encryption = encryption_package(
            self.sender, self.recipient, oversized, True
        )
        with self.assertRaises(lan_share.StorageLimitError):
            self.transfers.create(
                self.sender,
                self.recipient,
                "Encrypted file",
                ciphertext_size,
                "application/octet-stream",
                False,
                encryption,
                {"expiry_seconds": 0, "download_limit": 0, "self_destruct": False},
            )
        retained, _ciphertext = create_uploaded_transfer(
            self.transfers, self.sender, self.recipient, "old.bin", b"old"
        )
        self.transfers.transfers[retained["id"]]["sent_at"] = time.time() - 2 * 24 * 60 * 60
        self.assertEqual(1, self.transfers.apply_retention())
        row = self.transfers.list_for(self.recipient["id"])[0]
        self.assertEqual("cleaned", row["lifecycle_state"])

    def test_v33_unencrypted_transfer_is_preserved_without_false_encryption_label(self) -> None:
        transfer_id = "44444444-4444-4444-8444-444444444444"
        timestamp = time.time() - 20
        record = {
            "id": transfer_id,
            "sender_id": self.sender["id"],
            "sender_name": self.sender["name"],
            "recipient_id": self.recipient["id"],
            "recipient_name": self.recipient["name"],
            "filename": "legacy.txt",
            "storage_name": "legacy.txt",
            "content_type": "text/plain",
            "size": 6,
            "bytes_received": 6,
            "status": "sent",
            "created_at": timestamp,
            "updated_at": timestamp,
            "sent_at": timestamp,
            "delivered_at": None,
            "downloaded_at": None,
            "error": None,
            "sensitive": False,
        }
        self.transfers.path.write_text(
            json.dumps({"schema": 1, "transfers": [record]}), encoding="utf-8"
        )
        payload_dir = self.transfers.files_dir / transfer_id
        payload_dir.mkdir(parents=True)
        (payload_dir / "legacy.txt").write_bytes(b"legacy")
        migrated = lan_share.TransferStore(self.transfers.path, self.transfers.files_dir)
        row = migrated.list_for(self.recipient["id"])[0]
        self.assertFalse(row["encrypted"])
        self.assertTrue(row["available"])
        _transfer, path = migrated.download_target(transfer_id, self.recipient["id"])
        self.assertEqual(b"legacy", path.read_bytes())


@unittest.skipUnless(lan_share.CERTIFICATE_SUPPORT_AVAILABLE, "cryptography is not installed")
class CertificateTests(unittest.TestCase):
    def test_persistent_certificate_covers_localhost_and_lan_ip(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cert_path, key_path = lan_share.ensure_local_certificate(
                root, "192.168.77.15", "QA-Host"
            )
            self.assertTrue(cert_path.is_file())
            self.assertTrue(key_path.is_file())
            certificate = lan_share.x509.load_pem_x509_certificate(cert_path.read_bytes())
            san = certificate.extensions.get_extension_for_class(
                lan_share.x509.SubjectAlternativeName
            ).value
            self.assertIn("localhost", san.get_values_for_type(lan_share.x509.DNSName))
            self.assertIn(
                "192.168.77.15",
                {str(value) for value in san.get_values_for_type(lan_share.x509.IPAddress)},
            )
            second_cert, second_key = lan_share.ensure_local_certificate(
                root, "192.168.77.15", "QA-Host"
            )
            self.assertEqual(cert_path.read_bytes(), second_cert.read_bytes())
            self.assertEqual(key_path.read_bytes(), second_key.read_bytes())


class ProductionHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.server = lan_share.create_server(
            "127.0.0.1", 0, Path(self.temp.name), lan_ip="127.0.0.1", host_name="Hardening Host"
        )
        self.addCleanup(self.server.server_close)

    def test_settings_backup_excludes_secrets_and_restores_validated_controls(self) -> None:
        self.server.storage.update(
            {
                "quota_gb": 25,
                "minimum_free_gb": 2,
                "retention_days": 7,
                "auto_cleanup": False,
                "bandwidth_mbps": 10,
                "duplicate_detection": False,
            }
        )
        self.server.security.update(True, rotate=True)
        backup = self.server.export_settings()
        serialized = json.dumps(backup)
        self.assertEqual(lan_share.SETTINGS_BACKUP_FORMAT, backup["format"])
        self.assertNotIn(self.server.security.pairing_pin, serialized)
        self.assertNotIn("host_encryption_public_key", serialized)
        self.server.storage.update(
            {
                "quota_gb": 0,
                "minimum_free_gb": 1,
                "retention_days": 30,
                "auto_cleanup": True,
                "bandwidth_mbps": 0,
                "duplicate_detection": True,
            }
        )
        restored = self.server.restore_settings(backup)
        self.assertEqual(25, restored["storage"]["quota_gb"])
        self.assertFalse(restored["storage"]["auto_cleanup"])
        self.assertTrue(restored["security"]["pin_enabled"])
        self.assertEqual(lan_share.SCHEMA_VERSIONS, restored["schemas"]["current"])

    def test_invalid_settings_backup_is_rejected_without_importing_secrets(self) -> None:
        with self.assertRaisesRegex(ValueError, "not a LAN Share"):
            self.server.restore_settings({"format": "unknown", "schema": 1})
        backup = self.server.export_settings()
        backup["settings"]["storage"]["quota_gb"] = 11
        with self.assertRaisesRegex(ValueError, "supported quota"):
            self.server.restore_settings(backup)

    def test_schema_report_tracks_every_persistent_store(self) -> None:
        report = self.server.schema_report()
        self.assertTrue(report["compatible"])
        self.assertEqual(
            {"devices", "transfers", "storage", "security", "activity"},
            set(report["current"]),
        )


class HTTPIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.server = lan_share.create_server(
            "127.0.0.1",
            0,
            Path(self.temp.name),
            lan_ip="192.168.50.10",
            host_name="Test Host",
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.server.security.set_host_encryption_key(test_public_key("H", "J"))
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.admin_headers = {"X-Host-Token": self.server.host_token}
        self.session_cookies: dict[str, str] = {}
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def get(self, path: str, headers: dict[str, str] | None = None):
        request = urllib.request.Request(self.base + path, headers=headers or {})
        with urllib.request.urlopen(request, timeout=3) as response:
            return response, response.read()

    def post(self, path: str, payload: dict, headers: dict[str, str] | None = None):
        request_headers = {"Content-Type": "application/json", **(headers or {})}
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers=request_headers,
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=3) as response:
            return response, json.loads(response.read())

    def put(
        self,
        path: str,
        content: bytes,
        device_id: str,
        headers: dict[str, str] | None = None,
    ):
        request = urllib.request.Request(
            self.base + path,
            data=content,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Device-ID": device_id,
                **(headers or {}),
            },
            method="PUT",
        )
        with urllib.request.urlopen(request, timeout=3) as response:
            return response, json.loads(response.read())

    def delete(self, path: str, headers: dict[str, str] | None = None):
        request = urllib.request.Request(
            self.base + path,
            headers=headers or {},
            method="DELETE",
        )
        with urllib.request.urlopen(request, timeout=3) as response:
            return response, json.loads(response.read())

    def register_device(self, name: str, tab_id: str) -> str:
        response, payload = self.post(
            "/api/devices/register",
            {
                "tab_id": tab_id,
                "name": name,
                "device_type": "mobile",
                "pair_token": self.server.pair_token,
                "encryption_public_key": test_public_key(),
            },
        )
        device_id = payload["device"]["id"]
        pending_cookie = self._cookie_header(response)
        self.post(
            f"/api/devices/{device_id}/approve",
            {"approved": True},
            self.admin_headers,
        )
        paired_response, paired_body = self.get(
            "/api/pairing/status", {"Cookie": pending_cookie}
        )
        self.assertTrue(json.loads(paired_body)["approved"])
        session_cookie = self._merge_cookies(pending_cookie, self._cookie_header(paired_response))
        self.session_cookies[device_id] = session_cookie
        return device_id

    @staticmethod
    def _cookie_header(response) -> str:
        values = response.headers.get_all("Set-Cookie") or []
        return "; ".join(value.split(";", 1)[0] for value in values)

    @staticmethod
    def _merge_cookies(*headers: str) -> str:
        values: dict[str, str] = {}
        for header in headers:
            for item in header.split("; "):
                if "=" in item:
                    name, value = item.split("=", 1)
                    if value:
                        values[name] = value
                    else:
                        values.pop(name, None)
        return "; ".join(f"{name}={value}" for name, value in values.items())

    def auth(self, device_id: str) -> dict[str, str]:
        return {"Cookie": self.session_cookies[device_id]}

    def test_health_and_frontend_are_served(self) -> None:
        response, body = self.get("/health")
        self.assertEqual(200, response.status)
        health = json.loads(body)
        self.assertTrue(health["ok"])
        self.assertEqual("3.7.1", health["version"])
        response, html = self.get("/")
        self.assertEqual("text/html; charset=utf-8", response.headers["Content-Type"])
        self.assertIn(b"LAN Share", html)

    def test_system_diagnostics_and_settings_routes_are_host_only(self) -> None:
        for route in ("/api/system/diagnostics", "/api/system/settings-backup"):
            with self.assertRaises(urllib.error.HTTPError) as forbidden:
                self.get(route)
            self.assertEqual(403, forbidden.exception.code)

        _response, backup_body = self.get("/api/system/settings-backup", self.admin_headers)
        backup = json.loads(backup_body)["backup"]
        serialized = json.dumps(backup)
        self.assertEqual(lan_share.SETTINGS_BACKUP_FORMAT, backup["format"])
        self.assertNotIn('"pairing_pin":', serialized)
        backup["settings"]["storage"]["quota_gb"] = 10
        _response, restored = self.post(
            "/api/system/settings-restore", {"backup": backup}, self.admin_headers
        )
        self.assertTrue(restored["ok"])
        self.assertEqual(10, restored["storage"]["quota_gb"])
        self.assertEqual(lan_share.SCHEMA_VERSIONS, restored["schemas"]["current"])

        _response, diagnostics_body = self.get("/api/system/diagnostics", self.admin_headers)
        diagnostics = json.loads(diagnostics_body)["diagnostics"]
        self.assertEqual("3.7.1", diagnostics["app"]["version"])
        self.assertEqual(lan_share.SCHEMA_VERSIONS, diagnostics["schemas"]["current"])
        self.assertTrue(any(check["id"] == "loopback" for check in diagnostics["checks"]))

    def test_management_activity_transfer_delete_clear_and_device_remove(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as activity_forbidden:
            self.get("/api/activity")
        self.assertEqual(403, activity_forbidden.exception.code)

        recipient_id = self.register_device("Managed Phone", "managed-phone-01")
        payload, ciphertext = encrypted_http_payload(
            self.server.host_device(),
            self.server.require_device(recipient_id),
            "managed.bin",
            b"managed content",
        )
        _response, created = self.post("/api/transfers", payload, self.admin_headers)
        transfer_id = created["transfer"]["id"]
        self.put(
            f"/api/transfers/{transfer_id}/content",
            ciphertext,
            lan_share.HOST_DEVICE_ID,
            {**self.admin_headers, "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        _response, activity_body = self.get("/api/activity?limit=500", self.admin_headers)
        events = json.loads(activity_body)["events"]
        self.assertTrue(any(event["type"] == "transfer.sent" for event in events))
        self.assertTrue(any(event["type"] == "device.approved" for event in events))

        _response, deleted = self.delete(f"/api/transfers/{transfer_id}", self.admin_headers)
        self.assertEqual(transfer_id, deleted["transfer"]["id"])
        _response, transfer_body = self.get(
            f"/api/transfers?device_id={lan_share.HOST_DEVICE_ID}", self.admin_headers
        )
        self.assertEqual([], json.loads(transfer_body)["transfers"])

        _response, second = self.post("/api/transfers", payload, self.admin_headers)
        self.assertNotEqual(transfer_id, second["transfer"]["id"])
        _response, history_cleared = self.post(
            "/api/transfers/clear", {"scope": "all"}, self.admin_headers
        )
        self.assertEqual(1, history_cleared["deleted"])

        _response, removed = self.delete(f"/api/devices/{recipient_id}", self.admin_headers)
        self.assertEqual(recipient_id, removed["device"]["id"])
        _response, devices_body = self.get("/api/devices", self.admin_headers)
        self.assertEqual([], json.loads(devices_body)["devices"])

        _response, cleared = self.post("/api/activity/clear", {}, self.admin_headers)
        self.assertGreater(cleared["cleared"], 0)
        _response, empty_activity = self.get("/api/activity", self.admin_headers)
        self.assertEqual([], json.loads(empty_activity)["events"])

    def test_registration_cookie_recovers_identity(self) -> None:
        original_pair_token = self.server.pair_token
        response, payload = self.post(
            "/api/devices/register",
            {
                "tab_id": "integration-tab-01",
                "name": "Test Phone",
                "device_type": "mobile",
                "pair_token": self.server.pair_token,
                "encryption_public_key": test_public_key(),
            },
        )
        device_id = payload["device"]["id"]
        pending_cookie = self._cookie_header(response)
        _response, body = self.get("/api/bootstrap", {"Cookie": pending_cookie})
        bootstrap = json.loads(body)
        self.assertEqual(device_id, bootstrap["known_device"]["id"])
        self.assertFalse(bootstrap["session_authenticated"])
        self.assertEqual("pending", payload["device"]["trust_state"])
        self.assertTrue(payload["device"]["paired_via_qr"])
        self.assertNotEqual(original_pair_token, self.server.pair_token)

        self.post(
            f"/api/devices/{device_id}/approve", {"approved": True}, self.admin_headers
        )
        paired_response, paired_body = self.get(
            "/api/pairing/status", {"Cookie": pending_cookie}
        )
        self.assertTrue(json.loads(paired_body)["approved"])
        trusted_cookie = self._merge_cookies(
            pending_cookie, self._cookie_header(paired_response)
        )
        _response, trusted_body = self.get(
            "/api/bootstrap", {"Cookie": trusted_cookie}
        )
        self.assertTrue(json.loads(trusted_body)["session_authenticated"])

    def test_host_registry_and_origin_checks_are_enforced(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as registry_forbidden:
            self.get("/api/devices")
        self.assertEqual(403, registry_forbidden.exception.code)
        _response, registry = self.get("/api/devices", self.admin_headers)
        self.assertEqual([], json.loads(registry)["devices"])
        _response, public_status = self.get("/api/status")
        self.assertNotIn("pair_url", json.loads(public_status))
        _response, public_bootstrap = self.get("/api/bootstrap")
        self.assertNotIn("pair_url", json.loads(public_bootstrap))
        _response, host_bootstrap = self.get("/api/bootstrap?host=1")
        self.assertIn("pair_url", json.loads(host_bootstrap))

        with self.assertRaises(urllib.error.HTTPError) as cross_site:
            self.post(
                "/api/security/pairing-link",
                {"rotate": True},
                {**self.admin_headers, "Origin": "http://attacker.invalid"},
            )
        self.assertEqual(403, cross_site.exception.code)

    def test_optional_pairing_pin_is_rate_limited(self) -> None:
        _response, security = self.post(
            "/api/security/pairing-pin",
            {"enabled": True, "rotate": True},
            self.admin_headers,
        )
        self.assertTrue(security["security"]["pin_enabled"])
        for index in range(lan_share.PIN_ATTEMPT_LIMIT):
            with self.assertRaises(urllib.error.HTTPError) as wrong_pin:
                self.post(
                    "/api/devices/register",
                    {
                        "tab_id": f"wrong-pin-{index:03d}",
                        "name": "PIN Phone",
                        "device_type": "mobile",
                        "pair_token": self.server.pair_token,
                        "pairing_pin": "0000",
                    },
                )
            self.assertEqual(401, wrong_pin.exception.code)
        with self.assertRaises(urllib.error.HTTPError) as limited:
            self.post(
                "/api/devices/register",
                {
                    "tab_id": "wrong-pin-limit",
                    "name": "PIN Phone",
                    "device_type": "mobile",
                    "pair_token": self.server.pair_token,
                    "pairing_pin": "0000",
                },
            )
        self.assertEqual(429, limited.exception.code)
        self.assertEqual("60", limited.exception.headers["Retry-After"])

    def test_private_transfer_api_and_range_download(self) -> None:
        recipient_id = self.register_device("Recipient", "recipient-http1")
        other_id = self.register_device("Other", "other-http-tab1")
        content = b"0123456789-private-transfer"
        request_payload, ciphertext = encrypted_http_payload(
            self.server.host_device(),
            self.server.require_device(recipient_id),
            "phase-4.txt",
            content,
        )
        _response, created = self.post(
            "/api/transfers",
            request_payload,
            self.admin_headers,
        )
        transfer_id = created["transfer"]["id"]
        _response, uploaded = self.put(
            f"/api/transfers/{transfer_id}/content",
            ciphertext,
            lan_share.HOST_DEVICE_ID,
            {**self.admin_headers, "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        self.assertEqual("sent", uploaded["transfer"]["status"])

        _response, sensitive = self.post(
            f"/api/transfers/{transfer_id}/sensitive",
            {"device_id": recipient_id, "sensitive": True},
            self.auth(recipient_id),
        )
        self.assertTrue(sensitive["transfer"]["sensitive"])
        with self.assertRaises(urllib.error.HTTPError) as sensitive_forbidden:
            self.post(
                f"/api/transfers/{transfer_id}/sensitive",
                {"device_id": other_id, "sensitive": False},
                self.auth(other_id),
            )
        self.assertEqual(403, sensitive_forbidden.exception.code)

        _response, recipient_body = self.get(
            f"/api/transfers?device_id={recipient_id}", self.auth(recipient_id)
        )
        recipient_rows = json.loads(recipient_body)["transfers"]
        self.assertEqual(1, len(recipient_rows))
        self.assertEqual("incoming", recipient_rows[0]["direction"])
        _response, other_body = self.get(
            f"/api/transfers?device_id={other_id}", self.auth(other_id)
        )
        self.assertEqual([], json.loads(other_body)["transfers"])

        range_request = urllib.request.Request(
            self.base + f"/api/transfers/{transfer_id}/download?device_id={recipient_id}",
            headers={"Range": "bytes=2-6", **self.auth(recipient_id)},
        )
        with urllib.request.urlopen(range_request, timeout=3) as response:
            self.assertEqual(206, response.status)
            self.assertEqual(ciphertext[2:7], response.read())

        with self.assertRaises(urllib.error.HTTPError) as forbidden:
            self.get(
                f"/api/transfers/{transfer_id}/download?device_id={other_id}",
                self.auth(other_id),
            )
        self.assertEqual(403, forbidden.exception.code)

        _response, downloaded = self.get(
            f"/api/transfers/{transfer_id}/download?device_id={recipient_id}",
            self.auth(recipient_id),
        )
        self.assertEqual(ciphertext, downloaded)
        _response, final_body = self.get(
            f"/api/transfers?device_id={recipient_id}", self.auth(recipient_id)
        )
        self.assertEqual("downloaded", json.loads(final_body)["transfers"][0]["status"])

    def test_recipient_list_includes_host(self) -> None:
        device_id = self.register_device("Phone", "recipient-list01")
        _response, body = self.get(
            f"/api/recipients?device_id={device_id}", self.auth(device_id)
        )
        recipients = json.loads(body)["recipients"]
        self.assertTrue(any(item["id"] == lan_share.HOST_DEVICE_ID for item in recipients))

    def test_self_destruct_download_limit_and_transfer_revoke(self) -> None:
        recipient_id = self.register_device("One Time Recipient", "one-time-http")
        payload, ciphertext = encrypted_http_payload(
            self.server.host_device(),
            self.server.require_device(recipient_id),
            "secret-once.pdf",
            b"one-time payload",
            filename_encrypted=True,
            lifecycle={"expiry_seconds": 3600, "download_limit": 0, "self_destruct": True},
        )
        _response, created = self.post("/api/transfers", payload, self.admin_headers)
        transfer_id = created["transfer"]["id"]
        self.put(
            f"/api/transfers/{transfer_id}/content",
            ciphertext,
            lan_share.HOST_DEVICE_ID,
            {**self.admin_headers, "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        range_request = urllib.request.Request(
            self.base + f"/api/transfers/{transfer_id}/download?device_id={recipient_id}",
            headers={"Range": "bytes=0-3", **self.auth(recipient_id)},
        )
        with self.assertRaises(urllib.error.HTTPError) as no_range:
            urllib.request.urlopen(range_request, timeout=3)
        self.assertEqual(410, no_range.exception.code)

        _response, downloaded = self.get(
            f"/api/transfers/{transfer_id}/download?device_id={recipient_id}",
            self.auth(recipient_id),
        )
        self.assertEqual(ciphertext, downloaded)
        with self.assertRaises(urllib.error.HTTPError) as gone:
            self.get(
                f"/api/transfers/{transfer_id}/download?device_id={recipient_id}",
                self.auth(recipient_id),
            )
        self.assertEqual(410, gone.exception.code)
        _response, listing = self.get(
            f"/api/transfers?device_id={recipient_id}", self.auth(recipient_id)
        )
        row = json.loads(listing)["transfers"][0]
        self.assertEqual("destroyed", row["lifecycle_state"])
        self.assertEqual({}, row["encryption"]["envelopes"])

        revoke_payload, revoke_ciphertext = encrypted_http_payload(
            self.server.host_device(),
            self.server.require_device(recipient_id),
            "revoke-me.txt",
            b"revoke payload",
        )
        _response, revoke_created = self.post(
            "/api/transfers", revoke_payload, self.admin_headers
        )
        revoke_id = revoke_created["transfer"]["id"]
        self.put(
            f"/api/transfers/{revoke_id}/content",
            revoke_ciphertext,
            lan_share.HOST_DEVICE_ID,
            {**self.admin_headers, "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        _response, revoked = self.post(
            f"/api/transfers/{revoke_id}/revoke",
            {"device_id": lan_share.HOST_DEVICE_ID},
            self.admin_headers,
        )
        self.assertEqual("revoked", revoked["transfer"]["lifecycle_state"])

    def test_resumable_protected_download_session_api(self) -> None:
        recipient_id = self.register_device("Resume Recipient", "resume-http-001")
        payload, ciphertext = encrypted_http_payload(
            self.server.host_device(),
            self.server.require_device(recipient_id),
            "resume.bin",
            b"authenticated resume",
            filename_encrypted=True,
            lifecycle={"expiry_seconds": 0, "download_limit": 1, "self_destruct": False},
        )
        payload["dedup_token"] = "Z" * 43
        _response, created = self.post("/api/transfers", payload, self.admin_headers)
        transfer_id = created["transfer"]["id"]
        self.put(
            f"/api/transfers/{transfer_id}/content",
            ciphertext,
            lan_share.HOST_DEVICE_ID,
            {**self.admin_headers, "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        _response, session_payload = self.post(
            f"/api/transfers/{transfer_id}/download-session",
            {"device_id": recipient_id, "token": None},
            self.auth(recipient_id),
        )
        token = session_payload["session"]["token"]
        request = urllib.request.Request(
            self.base + f"/api/transfers/{transfer_id}/download?device_id={recipient_id}",
            headers={
                "Range": f"bytes=0-{len(ciphertext) - 1}",
                "X-Download-Session": token,
                **self.auth(recipient_id),
            },
        )
        with urllib.request.urlopen(request, timeout=3) as response:
            self.assertEqual(206, response.status)
            self.assertEqual(ciphertext, response.read())
        _response, completed = self.post(
            f"/api/transfers/{transfer_id}/download-session/complete",
            {"device_id": recipient_id, "token": token},
            self.auth(recipient_id),
        )
        self.assertEqual("destroyed", completed["transfer"]["lifecycle_state"])
        self.assertEqual(1, completed["transfer"]["download_count"])

    def test_storage_controls_diagnostics_and_private_dedup_api(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as no_admin:
            self.get("/api/storage")
        self.assertEqual(403, no_admin.exception.code)
        _response, updated = self.post(
            "/api/storage/settings",
            {
                "quota_gb": 10,
                "minimum_free_gb": 0,
                "retention_days": 7,
                "auto_cleanup": True,
                "bandwidth_mbps": 0,
                "duplicate_detection": True,
            },
            self.admin_headers,
        )
        self.assertEqual(10, updated["storage"]["quota_gb"])
        recipient_id = self.register_device("Dedupe Recipient", "dedupe-http-01")
        payload, ciphertext = encrypted_http_payload(
            self.server.host_device(),
            self.server.require_device(recipient_id),
            "duplicate.bin",
            b"same encrypted source",
        )
        payload["dedup_token"] = "Y" * 43
        _response, created = self.post("/api/transfers", payload, self.admin_headers)
        _response, resumed = self.post("/api/transfers", payload, self.admin_headers)
        self.assertEqual("resumed", resumed["recovery"])
        self.assertEqual(created["transfer"]["id"], resumed["transfer"]["id"])
        transfer_id = created["transfer"]["id"]
        self.put(
            f"/api/transfers/{transfer_id}/content",
            ciphertext,
            lan_share.HOST_DEVICE_ID,
            {**self.admin_headers, "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        _response, duplicate = self.post("/api/transfers", payload, self.admin_headers)
        self.assertEqual("duplicate", duplicate["recovery"])
        _response, diagnostics = self.post(
            "/api/storage/diagnostics", {"run": True}, self.admin_headers
        )
        self.assertEqual(0, diagnostics["diagnostics"]["corrupt_transfers"])

    def test_permission_enforcement_and_device_revoke(self) -> None:
        view_id = self.register_device("View Phone", "permission-view1")
        upload_id = self.register_device("Upload Phone", "permission-upload")
        full_id = self.register_device("Full Tablet", "permission-full01")
        admin_headers = self.admin_headers

        with self.assertRaises(urllib.error.HTTPError) as no_admin:
            self.post(f"/api/devices/{view_id}/permission", {"permission": "view"})
        self.assertEqual(403, no_admin.exception.code)

        _response, view_device = self.post(
            f"/api/devices/{view_id}/permission", {"permission": "view"}, admin_headers
        )
        _response, upload_device = self.post(
            f"/api/devices/{upload_id}/permission", {"permission": "upload"}, admin_headers
        )
        self.assertFalse(view_device["device"]["capabilities"]["can_upload"])
        self.assertFalse(upload_device["device"]["capabilities"]["can_view"])

        with self.assertRaises(urllib.error.HTTPError) as view_cannot_send:
            self.post(
                "/api/transfers",
                {
                    "sender_id": view_id,
                    "recipient_id": full_id,
                    "filename": "blocked.txt",
                    "size": 0,
                },
                self.auth(view_id),
            )
        self.assertEqual(403, view_cannot_send.exception.code)

        with self.assertRaises(urllib.error.HTTPError) as upload_cannot_receive:
            self.post(
                "/api/transfers",
                {
                    "sender_id": full_id,
                    "recipient_id": upload_id,
                    "filename": "blocked.txt",
                    "size": 0,
                },
                self.auth(full_id),
            )
        self.assertEqual(403, upload_cannot_receive.exception.code)

        allowed_payload, allowed_ciphertext = encrypted_http_payload(
            self.server.require_device(upload_id),
            self.server.host_device(),
            "allowed.txt",
            b"",
        )
        _response, created = self.post(
            "/api/transfers", allowed_payload, self.auth(upload_id)
        )
        self.put(
            f"/api/transfers/{created['transfer']['id']}/content",
            allowed_ciphertext,
            upload_id,
            {**self.auth(upload_id), "X-Chunk-Index": "0", "X-Chunk-Count": "1"},
        )
        _response, upload_transfers = self.get(
            f"/api/transfers?device_id={upload_id}", self.auth(upload_id)
        )
        rows = json.loads(upload_transfers)["transfers"]
        self.assertEqual(["outgoing"], [row["direction"] for row in rows])

        _response, revoked = self.post(
            f"/api/devices/{upload_id}/revoke", {"revoked": True}, admin_headers
        )
        self.assertTrue(revoked["device"]["revoked"])
        with self.assertRaises(urllib.error.HTTPError) as revoked_heartbeat:
            self.post(
                "/api/devices/heartbeat",
                {"device_id": upload_id, "tab_id": "permission-upload"},
                self.auth(upload_id),
            )
        self.assertEqual(403, revoked_heartbeat.exception.code)

        _response, restored = self.post(
            f"/api/devices/{upload_id}/revoke", {"revoked": False}, admin_headers
        )
        self.assertFalse(restored["device"]["revoked"])
        self.assertEqual("pending", restored["device"]["trust_state"])

    @unittest.skipUnless(lan_share.QR_AVAILABLE, "qrcode is not installed")
    def test_qr_is_generated_locally(self) -> None:
        response, body = self.get("/api/qr.svg")
        self.assertEqual("image/svg+xml", response.headers["Content-Type"])
        self.assertIn(b"<svg", body)
        self.assertGreater(len(body), 500)


if __name__ == "__main__":
    unittest.main()
