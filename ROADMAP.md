# LAN Share roadmap

## v3.0 — Device system — complete

- Device registration and names
- QR pairing
- Online/offline status
- Desktop/mobile responsive UI

## v3.1 — Private transfers — complete

- Explicit recipient selection
- Device-specific files
- Drag-and-drop and mobile picker
- Transfer progress
- Sent, delivered and downloaded states

## v3.2 — Permissions — complete

- View only
- Upload only
- Full access
- Device revoke and restore
- File-only Safe View integrated into send/receive surfaces

## v3.3 — Trusted devices and secure pairing — complete

- Host approval before trust
- Pending, Trusted and Revoked states
- Single-use expiring QR links
- Optional rate-limited pairing PIN
- Hashed, expiring device sessions
- Immediate session termination on revoke
- Request-origin checks and host-only administration
- Optional certificate-based HTTPS
- Secure v3.2 device migration

## v3.4 — Encrypted file lifecycle — complete

- Browser-owned P-256 device identity keys
- Per-transfer AES-256-GCM file keys
- Participant-specific ECDH key wrapping
- Authenticated chunked payload encryption
- Optional encrypted filenames, enabled by default
- Integrity verification before saving downloads
- Expiration and full-download limits
- Self-destruct after download
- Sender-controlled payload and key revoke
- Secure-by-default local HTTPS
- Safe v3.3 migration

## v3.5 — Reliability and storage — complete

- Resumable encrypted chunk uploads and downloads
- Pause, resume and retry across network changes
- Crash-safe transfer recovery
- Disk-space preflight checks and storage quotas
- Retention policies and automatic cleanup controls
- Bandwidth controls and corruption diagnostics
- Duplicate-content detection without exposing plaintext hashes

## v3.5.1 — Mobile download patch — complete

- Mobile downloads bypass the desktop file-system picker
- Verified files use the mobile browser's default Downloads location
- Desktop destination selection is optional in transfer settings
- Actionable storage-capacity error messaging
- Desktop direct-to-disk streaming and v3.5 recovery remain unchanged

## v3.6 — Management — complete

- Activity and transfer history
- Privacy-safe notifications
- Search, filters and bulk actions
- Actual device removal separate from revoke
- Individual transfer/file deletion
- Clear completed, failed or all history
- Storage dashboard and security audit events

## v3.7 — Production hardening — complete

- Installer and system-tray controls
- Firewall, certificate and connection diagnostics
- Schema migration and settings backup
- Device-key recovery/export safeguards
- Accessibility and touch/keyboard review
- Cross-device test matrix
- Performance, dependency and security review

## v3.7.1 — Multi-recipient transfer patch — complete

- Multi-select and Select all/Clear recipient controls
- One or more files sent to any number of trusted devices
- Independent encryption and key wrapping for every file-recipient pair
- Per-recipient progress, pause, retry, delivery, and download status
- Existing encryption-readiness and permission enforcement retained

Each release remains deliberately scoped. File Safe View affects only sent/received file surfaces. v3.7.1 keeps the v3.4 encryption format, v3.5 recovery model, v3.6 management data, and v3.7 hardening while adding browser-side multi-recipient fan-out.
