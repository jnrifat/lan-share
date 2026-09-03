# LAN Share v3.7.1 test matrix

Use this matrix for release acceptance on real devices. Automated checks cover protocol and browser cryptography; the rows below cover OS-owned certificate, firewall, file-picker, Downloads, tray, and touch behavior that a Linux test runner cannot reproduce.

| Platform | Browser | Pair and trust | Send/receive | Pause/resume | Download destination | Safe View | Recovery | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Windows 11 | Chrome current | QR + certificate | Both directions | Upload + desktop download | Picker and default Downloads | Toggle + shortcut | Export/import | Pending manual run |
| Windows 11 | Edge current | QR + certificate | Both directions | Upload + desktop download | Picker and default Downloads | Toggle + shortcut | Export/import | Pending manual run |
| Android current | Chrome current | QR + certificate | Both directions | Upload + download retry | Native Downloads, no folder picker | Touch controls | Export/import | Pending manual run |
| iOS current | Safari current | QR + certificate | Both directions | Network retry | Native download/share flow | Touch controls | Export/import | Pending manual run |
| macOS current | Safari current | QR + certificate | Both directions | Upload + Blob fallback | Browser Downloads | Keyboard + pointer | Export/import | Pending manual run |
| Linux current | Firefox current | QR + certificate | Both directions | Upload + Blob fallback | Browser Downloads | Keyboard + pointer | Export/import | Pending manual run |

## Windows installation acceptance

- Install with the default private-network firewall task and confirm the dashboard opens from the tray.
- Confirm Open dashboard, Open pairing page, and Stop LAN Share work.
- Reboot with the optional startup task selected and confirm exactly one host instance starts.
- Uninstall and confirm the private-network firewall rule and shortcuts are removed.

## Connection and certificate acceptance

- Run System diagnostics before and after accepting the local certificate on a second device.
- Confirm loopback and LAN listener checks pass on the host.
- Confirm the certificate names include localhost, the host name, 127.0.0.1, and the active LAN address.
- Temporarily block the private-network rule and confirm the LAN listener guidance identifies the likely firewall/network problem.

## Transfer acceptance

- Select two or more trusted devices, send one file, and confirm every device gets its own progress and transfer-history entry.
- Select two or more files and two or more devices; confirm all file-recipient combinations are created exactly once.
- Pause or disconnect one recipient's job and confirm the other recipients complete normally; retry only the affected job.
- Confirm **Select all**, **Clear**, individual toggles, offline encrypted recipients, and encryption-key-missing recipients behave as labelled.
- Send files of 0 B, 1 B, 1 MiB, 1 MiB + 1 B, and at least 2 GiB when suitable test storage is available.
- Pause during network fetch, decryption, disk write, and the last authenticated chunk; resume without duplicate download counts.
- Interrupt and restart the host during a multi-chunk upload, then reselect and resume the original file.
- Verify self-destruct, expiration, download limits, sender revoke, permissions, and ciphertext corruption detection.
- Verify mobile never requests a folder and produces the actionable storage message when the browser reports quota exhaustion.

## Recovery and accessibility acceptance

- Export a device identity with a 10+ character password; verify the file contains no plaintext private JWK.
- Reject the wrong password, a malformed file, and a recovery file belonging to another registered device.
- Restore the correct key and decrypt an earlier transfer for that device.
- Navigate the host with keyboard only, use both skip links, verify visible focus, close dialogs with Escape, and test 200% zoom.
- Check screen-reader names for transfer actions and a minimum 44 px touch target on mobile controls.
