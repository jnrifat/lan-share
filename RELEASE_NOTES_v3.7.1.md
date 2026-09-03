# LAN Share v3.7.1

LAN Share v3.7.1 is the multi-recipient release of the private local-network file sharing application.

## Highlights

- Send one or more files to multiple selected trusted devices in one action.
- Independent encrypted transfer state for every file-recipient pair.
- Per-device progress, pause, retry, delivery, and download tracking.
- Resumable encrypted uploads and downloads with restart recovery.
- Mobile downloads use the browser/OS Downloads flow instead of a desktop folder picker.
- Permanent device removal, transfer/history cleanup, activity logging, diagnostics, backup/restore, and storage controls.
- Optional pairing PIN, per-device permissions, filename protection, expiration, download limits, self-destruct, and sender revoke.
- Windows tray support and installer tooling with an optional private-network firewall rule.

## Windows

For the easiest installation, use `LAN-Share-v3.7.1-Setup.exe` from the GitHub Release once the installer workflow has completed.

The portable executable is `LANShare-v3.7.1.exe`.

LAN Share uses a self-signed local HTTPS certificate by default. The first browser connection on a device may therefore require an explicit local certificate trust/continue step.

## Verification

Compare the downloaded file's SHA-256 value with `CHECKSUMS-SHA256.txt` in the release. On PowerShell:

```powershell
Get-FileHash .\LANShare-v3.7.1.exe -Algorithm SHA256
```

## Notes

The v3.7.1 Windows binary is currently unsigned. Windows SmartScreen may show a reputation warning on some systems. Code signing can be added in a later release without changing LAN Share's local-network architecture.
