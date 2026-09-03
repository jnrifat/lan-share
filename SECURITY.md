# LAN Share v3.7.1 security notes

## Security boundary

New transfers are encrypted in the sender browser with per-file AES-256-GCM keys. Multi-recipient sending creates a separate transfer, random file key, ciphertext stream, and participant-specific P-256 ECDH envelope for every file-recipient pair. It does not reuse a group key or grant one recipient access to another recipient's transfer. The Python host stores and routes ciphertext; it never receives browser private keys or recovery passwords. Filename encryption remains enabled by default.

The host can still observe device identities, IP addresses, timing, ciphertext size, transfer lifecycle policy, and private duplicate equality. A compromised host executable can replace the JavaScript it serves, so package provenance and the release checksum remain important.

## Recovery safeguards

Device-key recovery files use PBKDF2-SHA-256 with 310,000 iterations, a random 128-bit salt, and AES-256-GCM with a random 96-bit IV. The device identifier and both JWKs are inside the authenticated ciphertext. Import validates the format, algorithm, curve, public/private coordinates, and current registered device ID before offering replacement.

Recovery files do not protect a weak or reused password. LAN Share cannot reset a forgotten recovery password. Store the recovery file separately from its password and delete obsolete copies after rotating a browser identity.

Host settings backups are intentionally different: they contain only non-secret storage controls and whether PIN protection is enabled. They exclude the PIN itself, sessions, public/private identity material, transfer history, and payloads. Enabling PIN protection through restore generates a fresh local PIN.

## Transport and browser trust

LAN Share creates a persistent self-signed local certificate on first start. Users must verify the printed address and explicitly trust that certificate in each browser. Automatic certificates do not enable HSTS because a browser must first complete its local trust decision. An administrator-supplied certificate enables HSTS.

HTTP mode is for loopback diagnostics. Remote browsers generally do not expose Web Crypto as a secure context over plain HTTP, so encrypted transfer creation is unavailable there.

## Local host controls

- Administrative routes require the random host token issued only to a loopback host dashboard.
- Mutating requests validate their Origin or Referer.
- Browser device sessions are random, hashed at rest, expiring, and invalidated on revoke/removal.
- Security headers deny framing, MIME sniffing, cross-origin embedding, remote scripts, plugins, and referrer leakage.
- The Windows installer requests a private-profile inbound firewall rule only; it does not open public networks.

## Reporting and operational response

Run the System diagnostics page after changing networks, ports, certificates, firewalls, or storage controls. If a private key or recovery password may be exposed, revoke affected transfers, remove or revoke the device, clear that browser identity, pair again, and create a new recovery file.
