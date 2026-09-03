"use strict";

const STORAGE = {
  deviceId: "lanShare.deviceId",
  deviceName: "lanShare.deviceName",
  theme: "lanShare.theme",
  privacy: "lanShare.privacy",
  encryptionPrivateKey: "lanShare.encryption.privateKey",
  encryptionPublicKey: "lanShare.encryption.publicKey",
  dedupKey: "lanShare.reliability.dedupKey",
  downloadSessions: "lanShare.reliability.downloadSessions",
  downloadPreferences: "lanShare.downloadPreferences",
  activitySeen: "lanShare.management.activitySeen",
};

const ENCRYPTED_CHUNK_BYTES = 1024 * 1024;
const AES_GCM_TAG_BYTES = 16;
const KEY_RECOVERY_FORMAT = "lan-share-device-key";
const KEY_RECOVERY_SCHEMA = 1;
const KEY_RECOVERY_ITERATIONS = 310000;
const KEY_RECOVERY_AAD = new TextEncoder().encode("LANShare-v3.7:device-key-recovery");
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

const DEFAULT_PRIVACY = Object.freeze({
  active: false,
  mode: "redacted",
  fileNames: true,
  metadata: true,
  redactNotifications: true,
  genericDownloads: true,
  keepExtensions: true,
  hoverReveal: false,
  activateOnBlur: true,
  idleSeconds: 60,
});

const DEFAULT_DOWNLOAD_PREFERENCES = Object.freeze({
  askDesktopLocation: true,
});

function loadPrivacySettings() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE.privacy) || "{}");
    const merged = { ...DEFAULT_PRIVACY };
    if (saved && typeof saved === "object") {
      Object.keys(DEFAULT_PRIVACY).forEach((key) => {
        if (Object.hasOwn(saved, key)) merged[key] = saved[key];
      });
    }
    if (!["blur", "redacted", "maximum"].includes(merged.mode)) merged.mode = "redacted";
    if (![0, 30, 60, 300].includes(Number(merged.idleSeconds))) merged.idleSeconds = 60;
    merged.idleSeconds = Number(merged.idleSeconds);
    return merged;
  } catch (_error) {
    return { ...DEFAULT_PRIVACY };
  }
}

function loadDownloadPreferences() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE.downloadPreferences) || "{}");
    return {
      ...DEFAULT_DOWNLOAD_PREFERENCES,
      ...(saved && typeof saved.askDesktopLocation === "boolean"
        ? { askDesktopLocation: saved.askDesktopLocation }
        : {}),
    };
  } catch (_error) {
    return { ...DEFAULT_DOWNLOAD_PREFERENCES };
  }
}

const state = {
  bootstrap: null,
  status: null,
  devices: [],
  recipients: [],
  transfers: [],
  storage: null,
  diagnostics: null,
  systemDiagnostics: null,
  activity: [],
  currentDevice: null,
  selectedRecipientIds: new Set(),
  recipientSelectionTouched: false,
  files: [],
  activeUploads: new Map(),
  activeDownloads: new Map(),
  downloadProgress: new Map(),
  deliveredAcks: new Set(),
  pairToken: new URLSearchParams(window.location.search).get("pair") || "",
  tabId: makeId(),
  deviceFilter: "all",
  hostTransferFilter: "all",
  mobileTransferFilter: "incoming",
  historySearch: "",
  historyStatusFilter: "all",
  historyDirectionFilter: "all",
  activityCategoryFilter: "all",
  activityLastFetched: 0,
  currentHostView: "overview",
  modalMode: "register",
  apiOnline: true,
  sending: false,
  stopped: false,
  privacy: loadPrivacySettings(),
  downloadPreferences: loadDownloadPreferences(),
  privacyPeek: false,
  privacyAliases: { files: new Map() },
  privacyAliasCounters: { files: 0 },
  privacyIdleTimer: null,
  privacyHoldTimer: null,
  suppressPrivacyClick: false,
  pendingRevokeDeviceId: null,
  pairingPollTimer: null,
  pairGeneration: null,
  encryptionIdentity: null,
  encryptionReady: false,
  encryptionError: null,
  modalReturnFocus: null,
  transferSecrets: new Map(),
  lifecycle: {
    expirySeconds: 86400,
    downloadLimit: 0,
    selfDestruct: false,
    encryptFilename: true,
  },
};

const hostMode = new URLSearchParams(window.location.search).get("host") === "1";

document.documentElement.dataset.theme = localStorage.getItem(STORAGE.theme) || "dark";

document.addEventListener("DOMContentLoaded", () => {
  bindPrivacyControls();
  applyPrivacySettings(false);
  bindCommonControls();
  bindTransferComposer("host");
  bindTransferComposer("mobile");
  bindLifecycleControls();
  bindStorageControls();
  bindSystemControls();
  bindKeyRecoveryControls();
  if (hostMode) startHost().catch(handleFatalError);
  else startClient().catch(handleFatalError);
});

function makeId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (letter) => {
    const random = Math.floor(Math.random() * 16);
    return (letter === "x" ? random : (random & 3) | 8).toString(16);
  });
}

function bytesToBase64Url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(base64);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function randomBytes(length) {
  const value = new Uint8Array(length);
  crypto.getRandomValues(value);
  return value;
}

async function dedupHmacKey() {
  let raw;
  try {
    raw = base64UrlToBytes(localStorage.getItem(STORAGE.dedupKey) || "");
  } catch (_error) {
    raw = new Uint8Array(0);
  }
  if (raw.length !== 32) {
    raw = randomBytes(32);
    localStorage.setItem(STORAGE.dedupKey, bytesToBase64Url(raw));
  }
  return crypto.subtle.importKey(
    "raw",
    raw,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

async function privateContentToken(file, item = null) {
  const key = await dedupHmacKey();
  const chunkMacs = [];
  const chunkCount = Math.max(1, Math.ceil(file.size / ENCRYPTED_CHUNK_BYTES));
  for (let index = 0; index < chunkCount; index += 1) {
    if (item?.pauseRequested) throw new DOMException("Upload paused", "AbortError");
    const start = index * ENCRYPTED_CHUNK_BYTES;
    const bytes = await file.slice(start, Math.min(file.size, start + ENCRYPTED_CHUNK_BYTES)).arrayBuffer();
    const domain = TEXT_ENCODER.encode(`LANShare-v3.5:dedup-chunk:${index}:${chunkCount}:`);
    const input = joinBytes(domain, new Uint8Array(bytes));
    chunkMacs.push(new Uint8Array(await crypto.subtle.sign("HMAC", key, input)));
    if (item) {
      item.progress = Math.min(12, Math.round(((index + 1) / chunkCount) * 12));
      renderUploadQueue();
    }
  }
  let combined = TEXT_ENCODER.encode(`LANShare-v3.5:dedup-root:${file.size}:${chunkCount}:`);
  chunkMacs.forEach((mac) => { combined = joinBytes(combined, mac); });
  return bytesToBase64Url(await crypto.subtle.sign("HMAC", key, combined));
}

function chunkIv(prefix, index) {
  const iv = new Uint8Array(12);
  iv.set(prefix, 0);
  new DataView(iv.buffer).setUint32(8, index, false);
  return iv;
}

function encryptedChunkAad(context, index, count) {
  // v3.4 is the stable encryption protocol domain; changing it would break existing ciphertext.
  return TEXT_ENCODER.encode(`LANShare-v3.4:content:${context}:${index}:${count}`);
}

function metadataAad(context) {
  return TEXT_ENCODER.encode(`LANShare-v3.4:metadata:${context}`);
}

function keyWrapAad(context, deviceId, keyId) {
  return TEXT_ENCODER.encode(`LANShare-v3.4:key:${context}:${deviceId}:${keyId}`);
}

async function ensureEncryptionIdentity() {
  if (state.encryptionIdentity) return state.encryptionIdentity;
  if (!window.isSecureContext || !crypto.subtle) {
    throw new Error("End-to-end encryption requires LAN Share HTTPS. Restart without --http and accept the local certificate.");
  }
  try {
    const privateJwk = JSON.parse(localStorage.getItem(STORAGE.encryptionPrivateKey) || "null");
    const publicJwk = JSON.parse(localStorage.getItem(STORAGE.encryptionPublicKey) || "null");
    if (privateJwk && publicJwk) {
      const privateKey = await crypto.subtle.importKey(
        "jwk", privateJwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"],
      );
      const publicKey = await crypto.subtle.importKey(
        "jwk", publicJwk, { name: "ECDH", namedCurve: "P-256" }, true, [],
      );
      state.encryptionIdentity = { privateKey, publicKey, privateJwk, publicJwk };
      return state.encryptionIdentity;
    }
  } catch (_error) {
    localStorage.removeItem(STORAGE.encryptionPrivateKey);
    localStorage.removeItem(STORAGE.encryptionPublicKey);
  }
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"],
  );
  const [privateJwk, publicJwk] = await Promise.all([
    crypto.subtle.exportKey("jwk", pair.privateKey),
    crypto.subtle.exportKey("jwk", pair.publicKey),
  ]);
  localStorage.setItem(STORAGE.encryptionPrivateKey, JSON.stringify(privateJwk));
  localStorage.setItem(STORAGE.encryptionPublicKey, JSON.stringify(publicJwk));
  state.encryptionIdentity = { privateKey: pair.privateKey, publicKey: pair.publicKey, privateJwk, publicJwk };
  return state.encryptionIdentity;
}

async function recoveryCipherKey(password, salt, usages) {
  const material = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: KEY_RECOVERY_ITERATIONS, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

function validateRecoveryPassword(password) {
  if (typeof password !== "string" || password.length < 10) {
    throw new Error("Use a recovery password with at least 10 characters.");
  }
}

async function createEncryptedKeyRecovery(identity, device, password) {
  validateRecoveryPassword(password);
  if (!identity?.privateJwk || !identity?.publicJwk || !device?.id) {
    throw new Error("This browser does not have a recoverable encryption identity yet.");
  }
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await recoveryCipherKey(password, salt, ["encrypt"]);
  const plaintext = TEXT_ENCODER.encode(JSON.stringify({
    format: KEY_RECOVERY_FORMAT,
    schema: KEY_RECOVERY_SCHEMA,
    device_id: device.id,
    device_name: device.name || "LAN Share device",
    created_at: new Date().toISOString(),
    private_jwk: identity.privateJwk,
    public_jwk: identity.publicJwk,
  }));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: KEY_RECOVERY_AAD, tagLength: 128 },
    key,
    plaintext,
  );
  return {
    format: KEY_RECOVERY_FORMAT,
    schema: KEY_RECOVERY_SCHEMA,
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: KEY_RECOVERY_ITERATIONS,
      salt: bytesToBase64Url(salt),
    },
    cipher: {
      name: "AES-GCM",
      iv: bytesToBase64Url(iv),
      ciphertext: bytesToBase64Url(ciphertext),
    },
  };
}

async function decryptKeyRecovery(backup, password, expectedDeviceId) {
  validateRecoveryPassword(password);
  if (
    !backup
    || backup.format !== KEY_RECOVERY_FORMAT
    || backup.schema !== KEY_RECOVERY_SCHEMA
    || backup.kdf?.name !== "PBKDF2"
    || backup.kdf?.hash !== "SHA-256"
    || backup.kdf?.iterations !== KEY_RECOVERY_ITERATIONS
    || backup.cipher?.name !== "AES-GCM"
  ) {
    throw new Error("This device-key recovery file is invalid or unsupported.");
  }
  try {
    const salt = base64UrlToBytes(backup.kdf.salt);
    const iv = base64UrlToBytes(backup.cipher.iv);
    const ciphertext = base64UrlToBytes(backup.cipher.ciphertext);
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 32) throw new Error("invalid lengths");
    const key = await recoveryCipherKey(password, salt, ["decrypt"]);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: KEY_RECOVERY_AAD, tagLength: 128 },
      key,
      ciphertext,
    );
    const recovered = JSON.parse(TEXT_DECODER.decode(plaintext));
    if (
      recovered.format !== KEY_RECOVERY_FORMAT
      || recovered.schema !== KEY_RECOVERY_SCHEMA
      || recovered.device_id !== expectedDeviceId
      || recovered.private_jwk?.kty !== "EC"
      || recovered.private_jwk?.crv !== "P-256"
      || typeof recovered.private_jwk?.d !== "string"
      || recovered.public_jwk?.kty !== "EC"
      || recovered.public_jwk?.crv !== "P-256"
      || recovered.private_jwk.x !== recovered.public_jwk.x
      || recovered.private_jwk.y !== recovered.public_jwk.y
    ) {
      throw new Error("identity mismatch");
    }
    const [privateKey, publicKey] = await Promise.all([
      crypto.subtle.importKey(
        "jwk", recovered.private_jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"],
      ),
      crypto.subtle.importKey(
        "jwk", recovered.public_jwk, { name: "ECDH", namedCurve: "P-256" }, true, [],
      ),
    ]);
    return {
      privateKey,
      publicKey,
      privateJwk: recovered.private_jwk,
      publicJwk: recovered.public_jwk,
      deviceName: recovered.device_name,
    };
  } catch (error) {
    if (error.message === "identity mismatch") {
      throw new Error("This recovery file belongs to a different LAN Share device.");
    }
    throw new Error("Recovery failed. Check the password and recovery file, then try again.");
  }
}

async function prepareEncryptionForCurrentDevice() {
  try {
    const identity = await ensureEncryptionIdentity();
    if (state.currentDevice) {
      const payload = await request("/api/devices/encryption-key", {
        method: "POST",
        body: JSON.stringify({ device_id: state.currentDevice.id, public_key: identity.publicJwk }),
      });
      state.currentDevice = payload.device;
    }
    state.encryptionReady = true;
    state.encryptionError = null;
  } catch (error) {
    state.encryptionReady = false;
    state.encryptionError = error.message || "Encryption identity is unavailable.";
  }
  renderEncryptionReadiness();
}

function renderEncryptionReadiness() {
  const selected = state.recipients.filter((recipient) => state.selectedRecipientIds.has(recipient.id));
  let message = "Authenticated encryption ready";
  let unavailable = false;
  if (!state.encryptionReady) {
    message = state.encryptionError || "Encryption identity unavailable";
    unavailable = true;
  } else if (selected.some((recipient) => !recipient.encryption_ready)) {
    message = "One or more selected devices must reconnect to publish an encryption key";
    unavailable = true;
  } else if (selected.length > 1) {
    message = `${selected.length} encrypted recipients ready`;
  } else if (selected.length === 1) {
    message = `${selected[0].name} · encrypted delivery ready`;
  }
  ["host", "mobile"].forEach((prefix) => {
    const node = document.getElementById(`${prefix}-encryption-state`);
    if (!node) return;
    node.textContent = message;
    node.closest(".encryption-readiness")?.classList.toggle("unavailable", unavailable);
  });
}

function bindLifecycleControls() {
  const descriptors = {
    "transfer-expiry": ["expirySeconds", Number],
    "download-limit": ["downloadLimit", Number],
    "encrypt-filename": ["encryptFilename", (value) => Boolean(value)],
    "self-destruct": ["selfDestruct", (value) => Boolean(value)],
  };
  Object.entries(descriptors).forEach(([suffix, [key, convert]]) => {
    ["host", "mobile"].forEach((prefix) => {
      const control = document.getElementById(`${prefix}-${suffix}`);
      if (!control) return;
      control.addEventListener("change", () => {
        state.lifecycle[key] = convert(control.type === "checkbox" ? control.checked : control.value);
        if (key === "selfDestruct" && state.lifecycle.selfDestruct) state.lifecycle.downloadLimit = 1;
        syncLifecycleControls();
      });
    });
  });
  syncLifecycleControls();
}

function syncLifecycleControls() {
  ["host", "mobile"].forEach((prefix) => {
    const expiry = document.getElementById(`${prefix}-transfer-expiry`);
    const limit = document.getElementById(`${prefix}-download-limit`);
    const filename = document.getElementById(`${prefix}-encrypt-filename`);
    const selfDestruct = document.getElementById(`${prefix}-self-destruct`);
    if (expiry) expiry.value = String(state.lifecycle.expirySeconds);
    if (limit) {
      limit.value = String(state.lifecycle.selfDestruct ? 1 : state.lifecycle.downloadLimit);
      limit.disabled = state.lifecycle.selfDestruct;
    }
    if (filename) filename.checked = state.lifecycle.encryptFilename;
    if (selfDestruct) selfDestruct.checked = state.lifecycle.selfDestruct;
  });
}

function bindStorageControls() {
  const save = document.getElementById("storage-save");
  const diagnostics = document.getElementById("storage-diagnostics");
  if (save) save.addEventListener("click", saveStorageControls);
  if (diagnostics) diagnostics.addEventListener("click", runStorageDiagnostics);
}

async function saveStorageControls() {
  const button = document.getElementById("storage-save");
  button.disabled = true;
  try {
    const payload = await request("/api/storage/settings", {
      method: "POST",
      body: JSON.stringify({
        quota_gb: Number(document.getElementById("storage-quota").value),
        minimum_free_gb: Number(document.getElementById("storage-minimum-free").value),
        retention_days: Number(document.getElementById("storage-retention").value),
        bandwidth_mbps: Number(document.getElementById("storage-bandwidth").value),
        auto_cleanup: document.getElementById("storage-auto-cleanup").checked,
        duplicate_detection: document.getElementById("storage-duplicate-detection").checked,
      }),
    });
    state.storage = payload.storage;
    renderStorageControls();
    showToast(payload.cleaned_transfers ? `${payload.cleaned_transfers} retained transfer${payload.cleaned_transfers === 1 ? "" : "s"} cleaned` : "Storage controls saved");
  } catch (error) {
    showToast(error.message || "Storage settings could not be saved", "error");
  } finally {
    button.disabled = false;
  }
}

async function runStorageDiagnostics() {
  const button = document.getElementById("storage-diagnostics");
  button.disabled = true;
  button.textContent = "Checking ciphertext…";
  try {
    const payload = await request("/api/storage/diagnostics", {
      method: "POST",
      body: JSON.stringify({ run: true }),
    });
    state.diagnostics = payload.diagnostics;
    renderStorageControls();
    const count = payload.diagnostics.corrupt_transfers;
    showToast(count ? `${count} storage integrity issue${count === 1 ? "" : "s"} found` : "Stored ciphertext integrity check passed", count ? "error" : "success");
  } catch (error) {
    showToast(error.message || "Integrity check failed", "error");
  } finally {
    button.disabled = false;
    button.textContent = "Run integrity check";
  }
}

function renderStorageControls() {
  if (!state.storage) return;
  const storage = state.storage;
  setText("storage-used", formatBytes(storage.used_bytes));
  setText("storage-free", formatBytes(storage.free_bytes));
  setText(
    "storage-quota-copy",
    storage.quota_bytes ? `${formatBytes(storage.quota_bytes)} app quota` : "No app quota · disk reserve still enforced",
  );
  setText("storage-reserved", `${formatBytes(storage.reserved_bytes)} reserved for resumable uploads`);
  const diagnostics = state.diagnostics;
  setText("storage-integrity", diagnostics ? (diagnostics.corrupt_transfers ? "Attention" : "Verified") : "Ready");
  setText(
    "storage-integrity-copy",
    diagnostics
      ? `${diagnostics.verified_transfers} verified · ${diagnostics.legacy_unverified_transfers} migrated`
      : "Authenticated chunks checked before resumable downloads",
  );
  setText("storage-health-label", diagnostics?.corrupt_transfers ? "Integrity issue detected" : "Storage protected");
  document.getElementById("storage-quota").value = String(storage.quota_gb);
  document.getElementById("storage-minimum-free").value = String(storage.minimum_free_gb);
  document.getElementById("storage-retention").value = String(storage.retention_days);
  document.getElementById("storage-bandwidth").value = String(storage.bandwidth_mbps);
  document.getElementById("storage-auto-cleanup").checked = storage.auto_cleanup;
  document.getElementById("storage-duplicate-detection").checked = storage.duplicate_detection;
}

function bindSystemControls() {
  document.getElementById("system-run-diagnostics")?.addEventListener("click", runSystemDiagnostics);
  document.getElementById("settings-export")?.addEventListener("click", exportHostSettings);
  document.getElementById("settings-import-button")?.addEventListener("click", () => {
    document.getElementById("settings-import-file").click();
  });
  document.getElementById("settings-import-file")?.addEventListener("change", importHostSettings);
  document.getElementById("open-key-recovery")?.addEventListener("click", () => {
    openPrivacyModal();
    document.getElementById("key-recovery-group").scrollIntoView({ block: "center", behavior: "smooth" });
    document.getElementById("key-recovery-password").focus();
  });
}

function bindKeyRecoveryControls() {
  document.getElementById("key-export")?.addEventListener("click", exportDeviceKey);
  document.getElementById("key-import-button")?.addEventListener("click", () => {
    document.getElementById("key-import-file").click();
  });
  document.getElementById("key-import-file")?.addEventListener("change", importDeviceKey);
}

function downloadJsonArtifact(filename, payload) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 0);
}

async function exportHostSettings() {
  try {
    const payload = await request("/api/system/settings-backup");
    downloadJsonArtifact(`LAN-Share-settings-${new Date().toISOString().slice(0, 10)}.json`, payload.backup);
    showToast("Settings backup exported without secrets or files");
  } catch (error) {
    showToast(error.message || "Settings backup could not be exported", "error");
  }
}

async function importHostSettings(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  try {
    const backup = JSON.parse(await file.text());
    if (!window.confirm("Restore host controls from this backup? Current storage and pairing-PIN settings will be replaced.")) return;
    const payload = await request("/api/system/settings-restore", {
      method: "POST",
      body: JSON.stringify({ backup }),
    });
    state.storage = payload.storage;
    state.bootstrap.security = payload.security;
    applyPairingPayload(payload);
    renderStorageControls();
    showToast("Validated settings restored; imported PIN secrets were not accepted");
    await runSystemDiagnostics();
  } catch (error) {
    showToast(error.message || "Settings backup could not be restored", "error");
  }
}

async function exportDeviceKey() {
  const password = document.getElementById("key-recovery-password").value;
  const button = document.getElementById("key-export");
  button.disabled = true;
  try {
    const identity = await ensureEncryptionIdentity();
    const backup = await createEncryptedKeyRecovery(identity, state.currentDevice, password);
    downloadJsonArtifact(`LAN-Share-${state.currentDevice.name.replace(/[^A-Za-z0-9_-]+/g, "-")}.lanshare-key`, backup);
    document.getElementById("key-recovery-password").value = "";
    showToast("Password-encrypted device key exported");
  } catch (error) {
    showToast(error.message || "Device key could not be exported", "error");
  } finally {
    button.disabled = false;
  }
}

async function importDeviceKey(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  const password = document.getElementById("key-recovery-password").value;
  try {
    const backup = JSON.parse(await file.text());
    const identity = await decryptKeyRecovery(backup, password, state.currentDevice?.id);
    if (!window.confirm(`Replace this browser's transfer identity with the recovery key for “${identity.deviceName || state.currentDevice.name}”?`)) return;
    localStorage.setItem(STORAGE.encryptionPrivateKey, JSON.stringify(identity.privateJwk));
    localStorage.setItem(STORAGE.encryptionPublicKey, JSON.stringify(identity.publicJwk));
    state.encryptionIdentity = identity;
    state.transferSecrets.clear();
    await prepareEncryptionForCurrentDevice();
    if (!state.encryptionReady) throw new Error(state.encryptionError || "Recovered key could not be published.");
    document.getElementById("key-recovery-password").value = "";
    showToast("Encrypted device identity restored");
    if (hostMode) await refreshHost();
    else await refreshClient();
  } catch (error) {
    showToast(error.message || "Device key recovery failed", "error");
  }
}

async function browserCapabilityChecks() {
  let storageMessage = "Browser storage estimate is unavailable.";
  let storageOkay = true;
  try {
    const estimate = await navigator.storage?.estimate?.();
    if (estimate?.quota) {
      storageMessage = `${formatBytes(estimate.quota - (estimate.usage || 0))} browser-managed space available.`;
      storageOkay = estimate.quota > (estimate.usage || 0);
    }
  } catch (_error) {
    storageOkay = false;
  }
  return [
    { label: "Secure browser context", ok: Boolean(window.isSecureContext), message: window.isSecureContext ? "Web Crypto is allowed." : "Open the HTTPS address and accept its certificate." },
    { label: "Web Crypto", ok: Boolean(crypto?.subtle), message: crypto?.subtle ? "P-256 and AES-GCM APIs are available." : "This browser cannot perform encrypted transfers." },
    { label: "Download path", ok: true, message: isMobileBrowser() ? "Mobile uses the native Downloads location." : window.showSaveFilePicker ? "Direct-to-disk picker is supported." : "Verified Blob downloads are supported." },
    { label: "Browser storage", ok: storageOkay, message: storageMessage },
  ];
}

async function runSystemDiagnostics() {
  if (!hostMode) return;
  const button = document.getElementById("system-run-diagnostics");
  button.disabled = true;
  button.textContent = "Checking…";
  setText("system-diagnostic-summary", "Testing host listeners, certificate, storage, dependencies, and this browser…");
  try {
    const [payload, browserChecks] = await Promise.all([
      request("/api/system/diagnostics"),
      browserCapabilityChecks(),
    ]);
    state.systemDiagnostics = { ...payload.diagnostics, browserChecks };
    renderSystemDiagnostics();
    showToast(state.systemDiagnostics.healthy && browserChecks.every((check) => check.ok) ? "System readiness checks passed" : "Diagnostics found items that need attention", state.systemDiagnostics.healthy ? "success" : "error");
  } catch (error) {
    setText("system-diagnostic-summary", error.message || "System diagnostics could not run.");
    showToast(error.message || "System diagnostics failed", "error");
  } finally {
    button.disabled = false;
    button.textContent = "Run diagnostics";
  }
}

function renderSystemDiagnostics() {
  const diagnostics = state.systemDiagnostics;
  if (!diagnostics) return;
  const allChecks = [...diagnostics.checks, ...diagnostics.browserChecks];
  const passed = allChecks.filter((check) => check.ok).length;
  const healthy = passed === allChecks.length;
  const orb = document.getElementById("system-health-orb");
  orb.classList.toggle("attention", !healthy);
  orb.querySelector("strong").textContent = `${passed}/${allChecks.length}`;
  orb.querySelector("span").textContent = healthy ? "checks passed" : "need attention";
  setText("system-diagnostic-summary", healthy
    ? "This host and browser are ready for encrypted LAN transfers."
    : "Review the failed checks below. A firewall or first-use certificate prompt can block another device even when this browser works.");

  const hostList = document.getElementById("system-check-list");
  hostList.replaceChildren(...diagnostics.checks.map(makeDiagnosticRow));
  const browserList = document.getElementById("browser-capabilities");
  browserList.replaceChildren(...diagnostics.browserChecks.map(makeDiagnosticRow));

  const details = document.getElementById("system-technical-details");
  const technical = {
    "LAN address": diagnostics.network.public_url,
    "Bind address": `${diagnostics.network.bind_host}:${diagnostics.network.port}`,
    "Runtime": `${diagnostics.runtime.platform} · Python ${diagnostics.runtime.python}`,
    "Certificate expires": diagnostics.certificate.expires_at || "Not configured",
    "Certificate fingerprint": diagnostics.certificate.fingerprint || "Not available",
    "Disk free": formatBytes(diagnostics.storage.free_bytes),
  };
  details.replaceChildren(...Object.entries(technical).map(([label, value]) => {
    const row = document.createElement("div");
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = label;
    description.textContent = value;
    row.append(term, description);
    return row;
  }));

  const schemaList = document.getElementById("schema-version-list");
  schemaList.replaceChildren(...Object.entries(diagnostics.schemas.current).map(([name, version]) => {
    const row = document.createElement("div");
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = titleCase(name);
    description.textContent = `Schema ${version}`;
    row.append(term, description);
    return row;
  }));
  const schemaReady = document.getElementById("schema-ready");
  schemaReady.textContent = diagnostics.schemas.compatible ? "Compatible" : "Attention";
  schemaReady.classList.toggle("attention", !diagnostics.schemas.compatible);
}

function makeDiagnosticRow(check) {
  const row = document.createElement("article");
  row.className = `diagnostic-item ${check.ok ? "passed" : "failed"}`;
  const marker = document.createElement("span");
  marker.textContent = check.ok ? "✓" : "!";
  marker.setAttribute("aria-hidden", "true");
  const copy = document.createElement("div");
  const label = document.createElement("strong");
  const message = document.createElement("small");
  label.textContent = check.label;
  message.textContent = check.message;
  copy.append(label, message);
  row.append(marker, copy);
  return row;
}

async function importEncryptionPublicKey(publicJwk) {
  return crypto.subtle.importKey(
    "jwk", publicJwk, { name: "ECDH", namedCurve: "P-256" }, false, [],
  );
}

async function deriveWrapKey(privateKey, publicJwk) {
  const publicKey = await importEncryptionPublicKey(publicJwk);
  return crypto.subtle.deriveKey(
    { name: "ECDH", public: publicKey },
    privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapFileKey(fileKeyBytes, participant, context) {
  if (!participant?.encryption_public_key || !participant?.encryption_key_id) {
    throw new Error(`${participant?.name || "The selected device"} has no encryption identity yet.`);
  }
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"],
  );
  const wrapKey = await deriveWrapKey(ephemeral.privateKey, participant.encryption_public_key);
  const wrapIv = randomBytes(12);
  const wrappedKey = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: wrapIv,
      additionalData: keyWrapAad(context, participant.id, participant.encryption_key_id),
      tagLength: 128,
    },
    wrapKey,
    fileKeyBytes,
  );
  const ephemeralJwk = await crypto.subtle.exportKey("jwk", ephemeral.publicKey);
  return {
    recipient_key_id: participant.encryption_key_id,
    ephemeral_public_key: {
      kty: "EC",
      crv: "P-256",
      x: ephemeralJwk.x,
      y: ephemeralJwk.y,
    },
    wrap_iv: bytesToBase64Url(wrapIv),
    wrapped_key: bytesToBase64Url(wrappedKey),
  };
}

async function createEncryptionPlan(file, recipient) {
  const identity = await ensureEncryptionIdentity();
  if (!state.currentDevice?.encryption_key_id || !recipient?.encryption_ready) {
    throw new Error("Both trusted devices must publish encryption identities. Refresh and try again.");
  }
  const fileKeyBytes = randomBytes(32);
  const fileKey = await crypto.subtle.importKey("raw", fileKeyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const context = bytesToBase64Url(randomBytes(16));
  const ivPrefix = randomBytes(8);
  const metadataIv = randomBytes(12);
  const metadata = {
    filename: file.name,
    content_type: file.type || "application/octet-stream",
    size: file.size,
  };
  const metadataCiphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: metadataIv, additionalData: metadataAad(context), tagLength: 128 },
    fileKey,
    TEXT_ENCODER.encode(JSON.stringify(metadata)),
  );
  const senderParticipant = {
    ...state.currentDevice,
    encryption_public_key: identity.publicJwk,
  };
  const [senderEnvelope, recipientEnvelope] = await Promise.all([
    wrapFileKey(fileKeyBytes, senderParticipant, context),
    wrapFileKey(fileKeyBytes, recipient, context),
  ]);
  const chunkCount = Math.max(1, Math.ceil(file.size / ENCRYPTED_CHUNK_BYTES));
  const ciphertextSize = file.size + chunkCount * AES_GCM_TAG_BYTES;
  return {
    fileKey,
    metadata,
    context,
    ivPrefix,
    chunkCount,
    ciphertextSize,
    encryption: {
      version: 1,
      algorithm: "ECDH-P256+A256GCM-CHUNKED",
      original_size: file.size,
      chunk_size: ENCRYPTED_CHUNK_BYTES,
      chunk_count: chunkCount,
      content_context: context,
      chunk_iv_prefix: bytesToBase64Url(ivPrefix),
      metadata_iv: bytesToBase64Url(metadataIv),
      metadata_ciphertext: bytesToBase64Url(metadataCiphertext),
      filename_encrypted: state.lifecycle.encryptFilename,
      envelopes: {
        [state.currentDevice.id]: senderEnvelope,
        [recipient.id]: recipientEnvelope,
      },
    },
  };
}

async function unlockTransfer(transfer) {
  if (!transfer.encrypted) return transfer;
  if (!transfer.available) {
    state.transferSecrets.delete(transfer.id);
    return { ...transfer, filename: "Encrypted file", content_type: "application/octet-stream" };
  }
  const cached = state.transferSecrets.get(transfer.id);
  if (cached) {
    return {
      ...transfer,
      filename: cached.metadata.filename,
      content_type: cached.metadata.content_type,
      size: cached.metadata.size,
      encryption_unlocked: true,
    };
  }
  try {
    const identity = await ensureEncryptionIdentity();
    const envelope = transfer.encryption?.envelopes?.[state.currentDevice.id];
    if (!envelope || envelope.recipient_key_id !== state.currentDevice.encryption_key_id) {
      throw new Error("This transfer was encrypted for an earlier browser identity.");
    }
    const wrapKey = await deriveWrapKey(identity.privateKey, envelope.ephemeral_public_key);
    const rawFileKey = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64UrlToBytes(envelope.wrap_iv),
        additionalData: keyWrapAad(
          transfer.encryption.content_context,
          state.currentDevice.id,
          envelope.recipient_key_id,
        ),
        tagLength: 128,
      },
      wrapKey,
      base64UrlToBytes(envelope.wrapped_key),
    );
    const fileKey = await crypto.subtle.importKey("raw", rawFileKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    const metadataBytes = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64UrlToBytes(transfer.encryption.metadata_iv),
        additionalData: metadataAad(transfer.encryption.content_context),
        tagLength: 128,
      },
      fileKey,
      base64UrlToBytes(transfer.encryption.metadata_ciphertext),
    );
    const metadata = JSON.parse(TEXT_DECODER.decode(metadataBytes));
    if (
      !metadata
      || typeof metadata.filename !== "string"
      || typeof metadata.content_type !== "string"
      || !Number.isSafeInteger(metadata.size)
    ) {
      throw new Error("Encrypted file metadata is invalid.");
    }
    const secret = {
      fileKey,
      metadata,
      context: transfer.encryption.content_context,
      ivPrefix: base64UrlToBytes(transfer.encryption.chunk_iv_prefix),
    };
    state.transferSecrets.set(transfer.id, secret);
    return { ...transfer, filename: metadata.filename, content_type: metadata.content_type, size: metadata.size, encryption_unlocked: true };
  } catch (error) {
    return { ...transfer, filename: "Encrypted file", content_type: "application/octet-stream", encryption_error: error.message || "Unable to unlock transfer" };
  }
}

async function unlockTransfers(transfers) {
  return Promise.all(transfers.map((transfer) => unlockTransfer(transfer)));
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    cache: "no-store",
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(hostMode && state.bootstrap?.host_token ? { "X-Host-Token": state.bootstrap.host_token } : {}),
      ...(options.headers || {}),
    },
  });
  let payload = {};
  try {
    payload = await response.json();
  } catch (_error) {
    // The HTTP status supplies the fallback error below.
  }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

async function getBootstrap() {
  const params = new URLSearchParams();
  if (state.pairToken) params.set("pair", state.pairToken);
  if (hostMode) params.set("host", "1");
  const suffix = params.size ? `?${params.toString()}` : "";
  state.bootstrap = await request(`/api/bootstrap${suffix}`);
  return state.bootstrap;
}

async function startHost() {
  document.body.classList.add("mode-host");
  document.getElementById("host-shell").hidden = false;
  await getBootstrap();
  state.currentDevice = state.bootstrap.host_device;
  await prepareEncryptionForCurrentDevice();
  setText("sidebar-address", stripProtocol(state.bootstrap.public_url));
  setText("pair-address", state.bootstrap.pair_url);
  bindHostNavigation();
  markReady();
  await refreshHost();
  window.setInterval(refreshHost, 1800);
}

async function startClient() {
  document.body.classList.add("mode-client");
  document.getElementById("client-shell").hidden = false;
  await getBootstrap();
  setText("mobile-host-name", state.bootstrap.host_name);
  bindMobileNavigation();
  markReady();

  const cookieDevice = state.bootstrap.known_device;
  if (cookieDevice?.trust_state === "revoked") {
    state.currentDevice = cookieDevice;
    localStorage.setItem(STORAGE.deviceId, cookieDevice.id);
    localStorage.setItem(STORAGE.deviceName, cookieDevice.name);
    showAccessBlocked(cookieDevice);
    window.setInterval(refreshClient, 1800);
    return;
  }

  if (cookieDevice && state.bootstrap.session_authenticated) {
    state.currentDevice = cookieDevice;
    localStorage.setItem(STORAGE.deviceId, cookieDevice.id);
    localStorage.setItem(STORAGE.deviceName, cookieDevice.name);
    await prepareEncryptionForCurrentDevice();
    await refreshClient();
  } else if (cookieDevice?.trust_state === "pending" && !state.bootstrap.pair_valid) {
    state.currentDevice = cookieDevice;
    showSessionEnded("This device needs host approval and a fresh pairing QR before it can reconnect.");
  } else if (state.bootstrap.pair_valid) {
    openNameModal("register", cookieDevice?.name || localStorage.getItem(STORAGE.deviceName) || suggestedDeviceName());
  } else {
    showSessionEnded("Scan the current QR code on the host dashboard to establish a trusted session.");
  }

  window.setInterval(heartbeat, 4500);
  window.setInterval(refreshClient, 1800);
}

function markReady() {
  requestAnimationFrame(() => {
    document.body.classList.remove("booting");
    document.body.classList.add("ready");
    window.setTimeout(() => {
      document.getElementById("boot-screen").hidden = true;
    }, 210);
  });
}

function bindPrivacyControls() {
  document.querySelectorAll(".privacy-toggle").forEach((button) => {
    button.addEventListener("click", () => {
      if (state.suppressPrivacyClick) {
        state.suppressPrivacyClick = false;
        return;
      }
      setPrivacyActive(!state.privacy.active, true);
    });
    button.addEventListener("pointerdown", () => {
      if (!state.privacy.active) return;
      window.clearTimeout(state.privacyHoldTimer);
      state.privacyHoldTimer = window.setTimeout(() => {
        state.privacyPeek = true;
        state.suppressPrivacyClick = true;
        applyPrivacySettings();
      }, 430);
    });
    ["pointerup", "pointercancel", "pointerleave"].forEach((eventName) => {
      button.addEventListener(eventName, stopPrivacyPeek);
    });
  });

  document.querySelectorAll(".privacy-settings-button").forEach((button) => {
    button.addEventListener("click", openPrivacyModal);
  });
  document.getElementById("privacy-modal-close").addEventListener("click", closePrivacyModal);
  document.getElementById("privacy-done").addEventListener("click", () => {
    closePrivacyModal();
    showToast("Transfer settings saved");
  });
  document.getElementById("privacy-master-button").addEventListener("click", () => {
    setPrivacyActive(!state.privacy.active, false);
  });
  document.getElementById("privacy-reset").addEventListener("click", () => {
    state.privacy = { ...DEFAULT_PRIVACY, active: state.privacy.active };
    savePrivacySettings();
    applyPrivacySettings();
    showToast("Recommended privacy settings restored");
  });
  document.getElementById("privacy-modal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closePrivacyModal();
  });

  document.querySelectorAll("[data-privacy-mode]").forEach((button) => {
    button.addEventListener("click", () => {
      state.privacy.mode = button.dataset.privacyMode;
      savePrivacySettings();
      applyPrivacySettings();
    });
  });

  const toggles = {
    "privacy-file-names": "fileNames",
    "privacy-metadata": "metadata",
    "privacy-window-blur": "activateOnBlur",
    "privacy-notifications": "redactNotifications",
    "privacy-downloads": "genericDownloads",
    "privacy-extensions": "keepExtensions",
    "privacy-hover-reveal": "hoverReveal",
  };
  Object.entries(toggles).forEach(([id, setting]) => {
    document.getElementById(id).addEventListener("change", (event) => {
      state.privacy[setting] = event.currentTarget.checked;
      savePrivacySettings();
      applyPrivacySettings();
    });
  });
  document.getElementById("privacy-idle-seconds").addEventListener("change", (event) => {
    state.privacy.idleSeconds = Number(event.currentTarget.value);
    savePrivacySettings();
    resetPrivacyIdleTimer();
  });
  document.getElementById("download-destination").addEventListener("change", (event) => {
    state.downloadPreferences.askDesktopLocation = event.currentTarget.value === "ask";
    saveDownloadPreferences();
    syncPrivacySettingsPanel();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !document.getElementById("privacy-modal").hidden) {
      closePrivacyModal();
      return;
    }
    if (event.altKey && event.shiftKey && event.key.toLowerCase() === "h") {
      event.preventDefault();
      setPrivacyActive(!state.privacy.active, true);
    }
  });
  ["pointerdown", "keydown", "scroll", "touchstart"].forEach((eventName) => {
    document.addEventListener(eventName, resetPrivacyIdleTimer, { passive: true });
  });
  window.addEventListener("blur", () => {
    if (state.privacy.activateOnBlur && !state.privacy.active) {
      setPrivacyActive(true, false);
    }
  });
}

function stopPrivacyPeek() {
  window.clearTimeout(state.privacyHoldTimer);
  if (!state.privacyPeek) return;
  state.privacyPeek = false;
  applyPrivacySettings();
  window.setTimeout(() => {
    state.suppressPrivacyClick = false;
  }, 650);
}

function setPrivacyActive(active, notifyUser = false) {
  state.privacy.active = Boolean(active);
  state.privacyPeek = false;
  savePrivacySettings();
  applyPrivacySettings();
  if (notifyUser) showToast(state.privacy.active ? "File Safe View turned on" : "File Safe View turned off");
}

function savePrivacySettings() {
  localStorage.setItem(STORAGE.privacy, JSON.stringify(state.privacy));
}

function saveDownloadPreferences() {
  localStorage.setItem(STORAGE.downloadPreferences, JSON.stringify(state.downloadPreferences));
}

function applyPrivacySettings(rerender = true) {
  const root = document.documentElement;
  const mode = state.privacy.active ? state.privacy.mode : "off";
  root.dataset.privacy = mode;
  root.classList.toggle("privacy-peek", state.privacyPeek);
  root.classList.toggle("privacy-hover-reveal", state.privacy.hoverReveal);

  document.querySelectorAll(".privacy-toggle").forEach((button) => {
    button.classList.toggle("active", state.privacy.active);
    button.classList.toggle("peeking", state.privacyPeek);
    button.setAttribute("aria-pressed", String(state.privacy.active));
    button.setAttribute("aria-label", state.privacy.active ? "Turn off File Safe View" : "Turn on File Safe View");
    const label = button.querySelector(".privacy-toggle-label");
    if (label) label.textContent = state.privacyPeek ? "Peeking" : state.privacy.active ? "File Safe View on" : "File Safe View";
  });
  document.querySelectorAll(".privacy-entry-status").forEach((node) => {
    node.textContent = state.privacy.active ? `${titleCase(state.privacy.mode)} protection is on` : "Currently off";
  });
  syncPrivacySettingsPanel();
  if (rerender) rerenderPrivacySurfaces();
  resetPrivacyIdleTimer();
}

function syncPrivacySettingsPanel() {
  const active = state.privacy.active;
  setText("privacy-live-title", active ? "File Safe View is on" : "File Safe View is off");
  setText(
    "privacy-live-copy",
    active ? `${titleCase(state.privacy.mode)} protection is covering file names and transfer details.` : "File names and transfer details are visible.",
  );
  const master = document.getElementById("privacy-master-button");
  master.textContent = active ? "Turn off" : "Turn on";
  document.querySelectorAll("[data-privacy-mode]").forEach((button) => {
    const selected = button.dataset.privacyMode === state.privacy.mode;
    button.classList.toggle("selected", selected);
    button.setAttribute("aria-checked", String(selected));
  });
  const values = {
    "privacy-file-names": state.privacy.fileNames,
    "privacy-metadata": state.privacy.metadata,
    "privacy-window-blur": state.privacy.activateOnBlur,
    "privacy-notifications": state.privacy.redactNotifications,
    "privacy-downloads": state.privacy.genericDownloads,
    "privacy-extensions": state.privacy.keepExtensions,
    "privacy-hover-reveal": state.privacy.hoverReveal,
  };
  Object.entries(values).forEach(([id, value]) => {
    document.getElementById(id).checked = Boolean(value);
  });
  ["privacy-file-names", "privacy-metadata"].forEach((id) => {
    document.getElementById(id).disabled = state.privacy.mode === "maximum";
  });
  document.getElementById("privacy-idle-seconds").value = String(state.privacy.idleSeconds);
  const destination = document.getElementById("download-destination");
  const mobileBrowser = isMobileBrowser();
  destination.value = mobileBrowser ? "downloads" : state.downloadPreferences.askDesktopLocation ? "ask" : "downloads";
  destination.disabled = mobileBrowser;
  setText(
    "download-destination-copy",
    mobileBrowser
      ? "Mobile downloads always use the browser's default Downloads location."
      : state.downloadPreferences.askDesktopLocation
        ? "A destination picker opens before encrypted downloads."
        : "Verified files go to the browser's default Downloads location.",
  );
}

function openPrivacyModal() {
  state.modalReturnFocus = document.activeElement;
  syncPrivacySettingsPanel();
  document.getElementById("privacy-modal").hidden = false;
  document.getElementById("privacy-modal-close").focus();
}

function closePrivacyModal() {
  document.getElementById("privacy-modal").hidden = true;
  if (state.modalReturnFocus?.focus) state.modalReturnFocus.focus();
  state.modalReturnFocus = null;
}

function resetPrivacyIdleTimer() {
  window.clearTimeout(state.privacyIdleTimer);
  if (state.privacy.active || !state.privacy.idleSeconds) return;
  state.privacyIdleTimer = window.setTimeout(() => {
    setPrivacyActive(true, false);
    showToast("File Safe View activated after inactivity");
  }, state.privacy.idleSeconds * 1000);
}

function rerenderPrivacySurfaces() {
  renderUploadQueue();
  renderAllTransferLists();
}

function privacyShouldHide(category, sensitive = false) {
  if (state.privacyPeek) return false;
  if (sensitive && category === "fileNames") return true;
  if (!state.privacy.active) return false;
  if (state.privacy.mode === "maximum") return true;
  return Boolean(state.privacy[category]);
}

function setPrivacyText(node, realValue, category, replacement, sensitive = false) {
  if (!node) return;
  const real = String(realValue ?? "");
  const hidden = privacyShouldHide(category, sensitive);
  node.classList.remove("privacy-obscured");
  if (!hidden) {
    node.textContent = real;
    return;
  }
  if (state.privacy.active && state.privacy.mode === "blur" && !sensitive) {
    node.textContent = real;
    node.classList.add("privacy-obscured");
    return;
  }
  node.textContent = replacement;
}

function aliasNumber(group, key) {
  const aliases = state.privacyAliases[group];
  if (!aliases.has(key)) {
    state.privacyAliasCounters[group] += 1;
    aliases.set(key, state.privacyAliasCounters[group]);
  }
  return aliases.get(key);
}

function filenameExtension(filename) {
  const match = String(filename).match(/\.([A-Za-z0-9]{1,8})$/);
  return match ? `.${match[1].toLowerCase()}` : "";
}

function genericFilename(filename, key) {
  const extension = filenameExtension(filename);
  const plainExtension = extension.slice(1);
  let kind = "File";
  if (["pdf", "doc", "docx", "txt", "rtf", "odt"].includes(plainExtension)) kind = "Document";
  else if (["xls", "xlsx", "csv", "ods"].includes(plainExtension)) kind = "Spreadsheet";
  else if (["jpg", "jpeg", "png", "gif", "webp", "svg", "heic"].includes(plainExtension)) kind = "Image";
  else if (["mp4", "mov", "mkv", "webm", "avi"].includes(plainExtension)) kind = "Video";
  else if (["mp3", "wav", "aac", "flac", "ogg", "m4a"].includes(plainExtension)) kind = "Audio";
  else if (["zip", "rar", "7z", "tar", "gz"].includes(plainExtension)) kind = "Archive";
  const visibleExtension = state.privacy.active && state.privacy.mode === "maximum"
    ? ""
    : state.privacy.keepExtensions
      ? extension
      : "";
  return `${kind} ${aliasNumber("files", key)}${visibleExtension}`;
}

function privacyDownloadName(transfer) {
  if (state.privacy.genericDownloads && privacyShouldHide("fileNames", transfer.sensitive)) {
    return genericFilename(transfer.filename, `transfer:${transfer.id}`);
  }
  return transfer.filename;
}

function showPrivacyToast(detailed, generic, type = "success") {
  showToast(state.privacy.active || state.privacy.redactNotifications ? generic : detailed, type);
}

function canUpload() {
  return Boolean(state.currentDevice?.capabilities?.can_upload);
}

function canView() {
  return Boolean(state.currentDevice?.capabilities?.can_view);
}

function permissionLabel(permission) {
  return { view: "View only", upload: "Upload only", full: "Full access" }[permission] || "Full access";
}

function permissionDescription(permission) {
  return {
    view: "Receive and download files; sending is disabled",
    upload: "Send files; receiving and downloading are disabled",
    full: "Send, receive and download files",
  }[permission] || "Send, receive and download files";
}

function bindCommonControls() {
  document.querySelectorAll(".theme-toggle").forEach((button) => {
    button.addEventListener("click", toggleTheme);
  });
  document.querySelectorAll(".copy-url").forEach((button) => {
    button.addEventListener("click", () => copyNetworkAddress(button.dataset.copyPair === "true"));
  });
  document.querySelectorAll(".rename-button").forEach((button) => {
    button.addEventListener("click", () => {
      if (state.currentDevice && !hostMode) openNameModal("rename", state.currentDevice.name);
    });
  });
  document.getElementById("name-form").addEventListener("submit", submitDeviceName);
  document.getElementById("name-cancel").addEventListener("click", closeNameModal);
  document.getElementById("revoke-cancel").addEventListener("click", closeRevokeModal);
  document.getElementById("revoke-confirm").addEventListener("click", confirmDeviceRevoke);
  document.getElementById("revoke-modal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeRevokeModal();
  });
  document.getElementById("access-check").addEventListener("click", checkAccessAgain);
  document.getElementById("pending-check").addEventListener("click", checkPairingStatus);
  document.getElementById("session-check").addEventListener("click", checkSessionAgain);
  document.getElementById("pairing-pin-toggle").addEventListener("click", togglePairingPin);
  document.getElementById("rotate-pairing-pin").addEventListener("click", rotatePairingPin);
  document.getElementById("rotate-pair-link").addEventListener("click", rotatePairingLink);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !document.getElementById("revoke-modal").hidden) closeRevokeModal();
  });
  document.addEventListener("keydown", trapActiveModalFocus);
  window.addEventListener("pagehide", sendGoodbye);
  window.addEventListener("pageshow", () => {
    state.stopped = false;
    if (state.currentDevice && !hostMode) heartbeat();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && state.currentDevice && !hostMode) heartbeat();
  });
}

function trapActiveModalFocus(event) {
  if (event.key !== "Tab") return;
  const backdrop = [...document.querySelectorAll(".modal-backdrop")].find((node) => !node.hidden);
  const dialog = backdrop?.querySelector('[role="dialog"], [role="alertdialog"]');
  if (!dialog) return;
  const focusable = [...dialog.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])')]
    .filter((node) => !node.hidden && node.getAttribute("aria-hidden") !== "true");
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

function bindHostNavigation() {
  document.querySelectorAll("[data-view]").forEach((button) => {
    button.addEventListener("click", () => setHostView(button.dataset.view));
  });
  document.querySelectorAll("[data-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.deviceFilter = button.dataset.filter;
      document.querySelectorAll("[data-filter]").forEach((item) => {
        item.classList.toggle("active", item === button);
      });
      renderDeviceGrid();
    });
  });
  document.querySelectorAll("[data-host-transfer-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.hostTransferFilter = button.dataset.hostTransferFilter;
      document.querySelectorAll("[data-host-transfer-filter]").forEach((item) => {
        item.classList.toggle("active", item === button);
      });
      renderHostTransfers();
    });
  });
  document.getElementById("history-search").addEventListener("input", (event) => {
    state.historySearch = event.currentTarget.value;
    renderManagement();
  });
  document.getElementById("history-direction-filter").addEventListener("change", (event) => {
    state.historyDirectionFilter = event.currentTarget.value;
    renderManagement();
  });
  document.getElementById("history-status-filter").addEventListener("change", (event) => {
    state.historyStatusFilter = event.currentTarget.value;
    renderManagement();
  });
  document.getElementById("activity-category-filter").addEventListener("change", (event) => {
    state.activityCategoryFilter = event.currentTarget.value;
    renderActivityTimeline();
  });
  document.querySelectorAll("[data-clear-history]").forEach((button) => {
    button.addEventListener("click", () => clearTransferHistory(button.dataset.clearHistory, button));
  });
  document.getElementById("clear-activity").addEventListener("click", clearActivityHistory);
}

function bindMobileNavigation() {
  document.querySelectorAll("[data-mobile-view]").forEach((button) => {
    button.addEventListener("click", () => {
      if (button.dataset.mobileView === "send" && !canUpload()) {
        showToast("This device is View only — sending is disabled", "error");
        return;
      }
      setMobileView(button.dataset.mobileView);
    });
  });
  document.querySelectorAll("[data-mobile-transfer-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      if (button.disabled) return;
      state.mobileTransferFilter = button.dataset.mobileTransferFilter;
      document.querySelectorAll("[data-mobile-transfer-filter]").forEach((item) => {
        item.classList.toggle("active", item === button);
      });
      renderMobileTransfers();
    });
  });
}

function bindTransferComposer(prefix) {
  const dropZone = document.getElementById(`${prefix}-drop-zone`);
  const input = document.getElementById(`${prefix}-file-input`);
  const sendButton = document.getElementById(`${prefix}-send-button`);
  if (!dropZone || !input || !sendButton) return;

  dropZone.addEventListener("click", () => {
    if (!state.sending && (prefix === "host" || canUpload())) input.click();
  });
  dropZone.addEventListener("keydown", (event) => {
    if ((event.key === "Enter" || event.key === " ") && !state.sending && (prefix === "host" || canUpload())) {
      event.preventDefault();
      input.click();
    }
  });
  input.addEventListener("change", () => {
    addFiles([...input.files]);
    input.value = "";
  });
  ["dragenter", "dragover"].forEach((name) => {
    dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      if (!state.sending) dropZone.classList.add("dragging");
    });
  });
  ["dragleave", "drop"].forEach((name) => {
    dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      dropZone.classList.remove("dragging");
    });
  });
  dropZone.addEventListener("drop", (event) => {
    if (!state.sending && (prefix === "host" || canUpload())) addFiles([...event.dataTransfer.files]);
  });
  sendButton.addEventListener("click", sendQueuedFiles);
}

function setHostView(view) {
  const labels = {
    overview: ["Host control center", "Good to see you"],
    transfers: ["Private file routing", "Send and receive"],
    devices: ["Live device registry", "Connected devices"],
    management: ["History and notifications", "Management center"],
    system: ["Production readiness", "System and recovery"],
    connect: ["Quick connection", "Pair a new device"],
  };
  if (!labels[view]) return;
  state.currentHostView = view;
  document.querySelectorAll(".nav-item").forEach((button) => {
    button.classList.toggle("active", button.dataset.view === view);
  });
  document.querySelectorAll(".view").forEach((page) => {
    page.classList.toggle("active", page.dataset.page === view);
  });
  setText("view-eyebrow", labels[view][0]);
  setText("view-title", labels[view][1]);
  if (view === "management" && state.activity.length) {
    localStorage.setItem(STORAGE.activitySeen, String(state.activity[0].created_at_unix || Date.now() / 1000));
    renderActivityNotificationBadge();
  }
  if (view === "system" && !state.systemDiagnostics) runSystemDiagnostics();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setMobileView(view) {
  document.querySelectorAll("[data-mobile-view]").forEach((button) => {
    button.classList.toggle("active", button.dataset.mobileView === view);
  });
  document.querySelectorAll(".mobile-page").forEach((page) => {
    page.classList.toggle("active", page.dataset.mobilePage === view);
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function refreshHost() {
  if (!state.currentDevice) return;
  try {
    const deviceId = encodeURIComponent(state.currentDevice.id);
    const refreshActivity = Date.now() - state.activityLastFetched > 5500;
    const [statusPayload, devicePayload, recipientPayload, transferPayload, storagePayload, activityPayload] = await Promise.all([
      request("/api/status"),
      request("/api/devices"),
      request(`/api/recipients?device_id=${deviceId}`),
      request(`/api/transfers?device_id=${deviceId}`),
      request("/api/storage"),
      refreshActivity ? request("/api/activity?limit=500") : Promise.resolve({ events: state.activity }),
    ]);
    state.status = statusPayload;
    state.devices = devicePayload.devices;
    state.recipients = recipientPayload.recipients;
    state.transfers = await unlockTransfers(transferPayload.transfers);
    state.storage = storagePayload.storage;
    state.activity = activityPayload.events;
    if (refreshActivity) state.activityLastFetched = Date.now();
    ensureRecipientStillExists();
    renderEncryptionReadiness();
    renderHost();
    acknowledgeIncomingDelivered();
    connectionRestored();
  } catch (error) {
    connectionLost(error);
  }
}

async function refreshClient() {
  if (!state.currentDevice) return;
  if (state.currentDevice.trust_state === "pending") {
    startPairingPoll();
    return;
  }
  try {
    const deviceId = encodeURIComponent(state.currentDevice.id);
    const [statusPayload, devicePayload] = await Promise.all([
      request("/api/status"),
      request(`/api/devices/me?device_id=${deviceId}`),
    ]);
    state.status = statusPayload;
    const uploadWasAllowed = canUpload();
    const viewWasAllowed = canView();
    const current = devicePayload.device;
    state.currentDevice = current;
    if (current.revoked) {
      showAccessBlocked(current);
      connectionRestored();
      return;
    }
    if (uploadWasAllowed && !canUpload()) state.activeUploads.forEach((upload) => upload.abort());
    if (viewWasAllowed && !canView()) state.activeDownloads.forEach((job) => job.controller?.abort());
    const [recipientPayload, transferPayload] = await Promise.all([
      canUpload() ? request(`/api/recipients?device_id=${deviceId}`) : Promise.resolve({ recipients: [] }),
      request(`/api/transfers?device_id=${deviceId}`),
    ]);
    state.recipients = recipientPayload.recipients;
    state.transfers = await unlockTransfers(transferPayload.transfers);
    ensureRecipientStillExists();
    renderEncryptionReadiness();
    renderClient();
    if (canView()) acknowledgeIncomingDelivered();
    connectionRestored();
  } catch (error) {
    if (error.status === 403 && /revoked/i.test(error.message)) showAccessBlocked(state.currentDevice);
    else if (error.status === 401) showSessionEnded(error.message);
    else connectionLost(error);
  }
}

async function registerDevice(name, deviceId = null) {
  const identity = await ensureEncryptionIdentity();
  const payload = await request("/api/devices/register", {
    method: "POST",
    body: JSON.stringify({
      device_id: deviceId,
      tab_id: state.tabId,
      name,
      device_type: detectDeviceType(),
      pair_token: state.pairToken,
      pairing_pin: document.getElementById("pairing-pin").value.trim(),
      encryption_public_key: identity.publicJwk,
    }),
  });
  state.currentDevice = payload.device;
  localStorage.setItem(STORAGE.deviceId, payload.device.id);
  localStorage.setItem(STORAGE.deviceName, payload.device.name);
  closeNameModal();
  showPendingApproval(payload.device);
  showToast("Pairing request sent to the host");
}

async function heartbeat() {
  if (!state.currentDevice || state.stopped || hostMode || state.currentDevice.trust_state !== "trusted") return;
  try {
    const payload = await request("/api/devices/heartbeat", {
      method: "POST",
      body: JSON.stringify({ device_id: state.currentDevice.id, tab_id: state.tabId }),
    });
    state.currentDevice = payload.device;
    connectionRestored();
  } catch (error) {
    if (error.status === 403 && /revoked/i.test(error.message)) showAccessBlocked(state.currentDevice);
    else if (error.status === 401) showSessionEnded(error.message);
    else connectionLost(error);
  }
}

function showPendingApproval(device) {
  state.currentDevice = device;
  state.stopped = true;
  setText("pending-device-name", device.name);
  document.getElementById("session-ended").hidden = true;
  document.getElementById("access-blocked").hidden = true;
  document.getElementById("pending-approval").hidden = false;
  startPairingPoll();
}

function startPairingPoll() {
  if (state.pairingPollTimer) return;
  state.pairingPollTimer = window.setInterval(checkPairingStatus, 1800);
}

function stopPairingPoll() {
  if (!state.pairingPollTimer) return;
  window.clearInterval(state.pairingPollTimer);
  state.pairingPollTimer = null;
}

async function checkPairingStatus() {
  const button = document.getElementById("pending-check");
  button.disabled = true;
  try {
    const payload = await request("/api/pairing/status");
    state.currentDevice = payload.device;
    if (!payload.approved) return;
    stopPairingPoll();
    state.stopped = false;
    document.getElementById("pending-approval").hidden = true;
    localStorage.setItem(STORAGE.deviceId, payload.device.id);
    localStorage.setItem(STORAGE.deviceName, payload.device.name);
    showToast("Host approved this trusted device");
    await prepareEncryptionForCurrentDevice();
    await heartbeat();
    await refreshClient();
  } catch (error) {
    if (error.status === 403) {
      stopPairingPoll();
      showAccessBlocked(state.currentDevice);
    } else if (error.status === 401) {
      stopPairingPoll();
      showSessionEnded(error.message);
    }
  } finally {
    button.disabled = false;
  }
}

function showSessionEnded(message) {
  state.stopped = true;
  stopPairingPoll();
  setText("session-ended-copy", message || "This trusted session ended. Scan the current host QR code to pair again.");
  document.getElementById("name-modal").hidden = true;
  document.getElementById("pending-approval").hidden = true;
  document.getElementById("access-blocked").hidden = true;
  document.getElementById("session-ended").hidden = false;
}

async function checkSessionAgain() {
  await getBootstrap();
  if (state.bootstrap.session_authenticated && state.bootstrap.known_device) {
    state.currentDevice = state.bootstrap.known_device;
    state.stopped = false;
    document.getElementById("session-ended").hidden = true;
    await prepareEncryptionForCurrentDevice();
    await refreshClient();
  } else if (state.bootstrap.pair_valid) {
    document.getElementById("session-ended").hidden = true;
    openNameModal("register", state.bootstrap.known_device?.name || suggestedDeviceName());
  } else {
    showToast("Scan the current QR code on the host dashboard", "error");
  }
}

function showAccessBlocked(device) {
  if (device) state.currentDevice = device;
  state.stopped = true;
  state.sending = false;
  state.activeUploads.forEach((upload) => upload.abort());
  state.activeUploads.clear();
  state.activeDownloads.forEach((job) => job.controller?.abort());
  state.activeDownloads.clear();
  document.getElementById("name-modal").hidden = true;
  document.getElementById("pending-approval").hidden = true;
  document.getElementById("session-ended").hidden = true;
  document.getElementById("access-blocked").hidden = false;
}

async function checkAccessAgain() {
  const button = document.getElementById("access-check");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    await getBootstrap();
    const current = state.bootstrap.known_device;
    if (current?.trust_state === "revoked") {
      showToast("Access is still revoked", "error");
    } else {
      document.getElementById("access-blocked").hidden = true;
      showSessionEnded("Access can be restored after you scan a fresh host pairing QR code.");
    }
  } finally {
    button.disabled = false;
    button.textContent = "Check access again";
  }
}

function sendGoodbye() {
  if (!state.currentDevice || state.stopped || hostMode) return;
  state.stopped = true;
  if (!navigator.sendBeacon) return;
  const body = new Blob(
    [JSON.stringify({ device_id: state.currentDevice.id, tab_id: state.tabId })],
    { type: "application/json" },
  );
  navigator.sendBeacon("/api/devices/goodbye", body);
}

async function submitDeviceName(event) {
  event.preventDefault();
  const input = document.getElementById("device-name");
  const error = document.getElementById("name-error");
  const name = input.value.trim().replace(/\s+/g, " ");
  if (name.length < 2) {
    error.textContent = "Use at least 2 characters.";
    return;
  }
  const submit = event.currentTarget.querySelector("button[type='submit']");
  submit.disabled = true;
  error.textContent = "";
  try {
    if (state.modalMode === "rename" && state.currentDevice) {
      const payload = await request("/api/devices/name", {
        method: "POST",
        body: JSON.stringify({ device_id: state.currentDevice.id, name }),
      });
      state.currentDevice = payload.device;
      localStorage.setItem(STORAGE.deviceName, payload.device.name);
      closeNameModal();
      renderClient();
      showToast("Device name updated");
    } else {
      await registerDevice(name, localStorage.getItem(STORAGE.deviceId));
    }
  } catch (requestError) {
    error.textContent = requestError.message;
  } finally {
    submit.disabled = false;
  }
}

function openNameModal(mode, value = "") {
  state.modalMode = mode;
  const modal = document.getElementById("name-modal");
  const input = document.getElementById("device-name");
  const title = document.getElementById("name-modal-title");
  const submit = document.querySelector("#name-form button[type='submit']");
  const cancel = document.getElementById("name-cancel");
  const pinRow = document.getElementById("pairing-pin-row");
  title.textContent = mode === "rename" ? "Rename this device" : "Name this device";
  submit.textContent = mode === "rename" ? "Save new name" : "Connect device";
  cancel.hidden = mode !== "rename";
  pinRow.hidden = mode === "rename" || !state.bootstrap?.pin_required;
  const pinInput = document.getElementById("pairing-pin");
  pinInput.value = "";
  pinInput.required = !pinRow.hidden;
  input.value = value;
  document.getElementById("name-error").textContent = "";
  modal.hidden = false;
  window.setTimeout(() => input.focus(), 30);
}

function closeNameModal() {
  document.getElementById("name-modal").hidden = true;
}

function addFiles(files) {
  if (!hostMode && !canUpload()) {
    showToast("This device is View only — sending is disabled", "error");
    return;
  }
  const additions = files.filter((file) => file instanceof File).map((file) => ({
    id: makeId(),
    file,
    status: "queued",
    progress: 0,
    speed: 0,
    eta: null,
    error: null,
    transferId: null,
    sensitive: false,
    pauseRequested: false,
    dedupToken: null,
    recovery: null,
  }));
  state.files.push(...additions);
  renderUploadQueue();
}

function removeQueuedFile(id) {
  const active = state.activeUploads.get(id);
  if (active) {
    const item = state.files.find((candidate) => candidate.id === id);
    if (item) item.pauseRequested = true;
    active.abort();
    if (item?.transferId) {
      request(`/api/transfers/${encodeURIComponent(item.transferId)}/pause`, {
        method: "POST",
        body: JSON.stringify({ device_id: state.currentDevice.id }),
      }).catch(() => {});
    }
  }
  state.files = state.files.filter((item) => item.id !== id);
  renderUploadQueue();
}

async function sendQueuedFiles() {
  if (state.sending || !state.currentDevice || !state.selectedRecipientIds.size) return;
  if (!hostMode && !canUpload()) {
    showToast("This device is View only — sending is disabled", "error");
    return;
  }
  const pending = state.files.filter((item) => ["queued", "failed", "paused"].includes(item.status));
  if (!pending.length) return;
  const recipients = state.recipients.filter(
    (recipient) => state.selectedRecipientIds.has(recipient.id) && recipient.encryption_ready,
  );
  if (!recipients.length) return;
  state.sending = true;
  renderUploadQueue();
  try {
    const retryJobs = pending.filter(
      (item) => item.recipientId && state.selectedRecipientIds.has(item.recipientId),
    );
    const freshSources = pending.filter((item) => !item.recipientId);
    const readySources = [];
    for (const source of freshSources) {
      source.status = "preparing";
      source.pauseRequested = false;
      source.error = null;
      renderUploadQueue();
      try {
        source.dedupToken ||= await privateContentToken(source.file, source);
        if (!state.files.some((item) => item.id === source.id)) continue;
        source.status = "queued";
        readySources.push(source);
      } catch (error) {
        source.status = source.pauseRequested || error.name === "AbortError" ? "paused" : "failed";
        source.error = source.status === "failed" ? error.message || "File preparation failed" : null;
      }
    }
    const expanded = expandRecipientJobs(readySources, recipients);
    if (expanded.length) {
      const replacements = new Map();
      expanded.forEach((job) => {
        if (!replacements.has(job.sourceId)) replacements.set(job.sourceId, []);
        replacements.get(job.sourceId).push(job);
      });
      state.files = state.files.flatMap((item) => replacements.get(item.id) || [item]);
    }
    const jobs = [...retryJobs, ...expanded];
    renderUploadQueue();
    for (const item of jobs) {
      if (!state.files.some((candidate) => candidate.id === item.id)) continue;
      await uploadOneFile(item);
    }
    const succeeded = jobs.filter((item) => item.status === "sent").length;
    if (succeeded) {
      const recipientCount = new Set(jobs.filter((item) => item.status === "sent").map((item) => item.recipientId)).size;
      showToast(`${succeeded} encrypted deliver${succeeded === 1 ? "y" : "ies"} sent to ${recipientCount} device${recipientCount === 1 ? "" : "s"}`);
    }
    window.setTimeout(() => {
      state.files = state.files.filter((item) => item.status !== "sent");
      renderUploadQueue();
    }, 1800);
    if (hostMode) await refreshHost();
    else await refreshClient();
  } finally {
    state.sending = false;
    renderUploadQueue();
  }
}

function expandRecipientJobs(sourceItems, recipients) {
  return sourceItems.flatMap((source) => recipients.map((recipient) => ({
    ...source,
    id: makeId(),
    sourceId: source.id,
    recipientId: recipient.id,
    recipientName: recipient.name,
    recipientType: recipient.type,
    status: "queued",
    progress: 0,
    speed: 0,
    eta: null,
    error: null,
    transferId: null,
    recovery: null,
    pauseRequested: false,
  })));
}

async function uploadOneFile(item) {
  item.status = "preparing";
  item.pauseRequested = false;
  item.error = null;
  item.progress = 0;
  renderUploadQueue();
  try {
    if (!state.encryptionReady) throw new Error(state.encryptionError || "Encryption is not ready.");
    const recipient = state.recipients.find((candidate) => candidate.id === item.recipientId);
    if (!recipient?.encryption_ready) throw new Error("The selected device has no encryption identity.");
    item.dedupToken ||= await privateContentToken(item.file, item);
    let plan = await createEncryptionPlan(item.file, recipient);
    const createBody = JSON.stringify({
      sender_id: state.currentDevice.id,
      recipient_id: item.recipientId,
      filename: state.lifecycle.encryptFilename ? "Encrypted file" : item.file.name,
      size: plan.ciphertextSize,
      content_type: "application/octet-stream",
      sensitive: item.sensitive,
      dedup_token: item.dedupToken,
      encryption: plan.encryption,
      lifecycle: {
        expiry_seconds: state.lifecycle.expirySeconds,
        download_limit: state.lifecycle.downloadLimit,
        self_destruct: state.lifecycle.selfDestruct,
      },
    });
    const created = await retryNetworkOperation(
      () => request("/api/transfers", { method: "POST", body: createBody }),
      item,
    );
    item.transferId = created.transfer.id;
    item.recovery = created.recovery;
    if (created.recovery === "duplicate") {
      item.status = "sent";
      item.progress = 100;
      item.error = null;
      showPrivacyToast(`${item.file.name} is already stored for this recipient`, "Duplicate file already stored for this recipient");
      renderUploadQueue();
      return;
    }
    if (created.recovery === "resumed") {
      const unlocked = await unlockTransfer({ ...created.transfer, direction: "outgoing" });
      if (!unlocked.encryption_unlocked) throw new Error(unlocked.encryption_error || "The paused transfer key could not be recovered.");
      plan = encryptionPlanFromTransfer(item.file, unlocked);
    } else {
      state.transferSecrets.set(item.transferId, {
        fileKey: plan.fileKey,
        metadata: plan.metadata,
        context: plan.context,
        ivPrefix: plan.ivPrefix,
      });
    }
    await uploadEncryptedFile(item, plan);
    item.status = "sent";
    item.progress = 100;
  } catch (error) {
    if (item.pauseRequested || error.name === "AbortError") {
      item.status = "paused";
      item.error = null;
    } else {
      item.status = "failed";
      item.error = error.message || "Upload failed";
    }
  }
  renderUploadQueue();
}

function encryptionPlanFromTransfer(file, transfer) {
  const secret = state.transferSecrets.get(transfer.id);
  if (!secret) throw new Error("The paused encrypted file key is unavailable in this browser.");
  if (Number(transfer.encryption.original_size) !== file.size) {
    throw new Error("Resuming requires the same original file.");
  }
  return {
    fileKey: secret.fileKey,
    metadata: secret.metadata,
    context: secret.context,
    ivPrefix: secret.ivPrefix,
    chunkCount: transfer.encryption.chunk_count,
    ciphertextSize: transfer.ciphertext_size,
    encryption: transfer.encryption,
  };
}

async function uploadEncryptedFile(item, plan) {
  const startedAt = performance.now();
  const recovery = await retryNetworkOperation(
    () => request(`/api/transfers/${encodeURIComponent(item.transferId)}/upload-status?device_id=${encodeURIComponent(state.currentDevice.id)}`),
    item,
  );
  const missing = new Set(recovery.missing_parts);
  let completedBytes = plan.ciphertextSize - [...missing].reduce(
    (total, index) => total + encryptedChunkLength(plan.encryption, index),
    0,
  );
  item.status = "uploading";
  item.progress = Math.min(100, Math.round((completedBytes / plan.ciphertextSize) * 100));
  renderUploadQueue();
  for (let index = 0; index < plan.chunkCount; index += 1) {
    if (!missing.has(index)) continue;
    if (item.pauseRequested) throw new DOMException("Upload paused", "AbortError");
    const start = index * ENCRYPTED_CHUNK_BYTES;
    const end = Math.min(item.file.size, start + ENCRYPTED_CHUNK_BYTES);
    const plaintext = await item.file.slice(start, end).arrayBuffer();
    const ciphertext = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: chunkIv(plan.ivPrefix, index),
        additionalData: encryptedChunkAad(plan.context, index, plan.chunkCount),
        tagLength: 128,
      },
      plan.fileKey,
      plaintext,
    );
    await uploadEncryptedChunk(item, ciphertext, index, plan.chunkCount);
    completedBytes += ciphertext.byteLength;
    item.progress = Math.min(100, Math.round((completedBytes / plan.ciphertextSize) * 100));
    const seconds = Math.max(0.1, (performance.now() - startedAt) / 1000);
    item.speed = completedBytes / seconds;
    item.eta = item.speed > 0 ? Math.max(0, (plan.ciphertextSize - completedBytes) / item.speed) : null;
    renderUploadQueue();
  }
}

function encryptedChunkLength(encryption, index) {
  const plainLength = index === encryption.chunk_count - 1
    ? encryption.original_size - encryption.chunk_size * index
    : encryption.chunk_size;
  return plainLength + AES_GCM_TAG_BYTES;
}

async function uploadEncryptedChunk(item, ciphertext, partIndex, partCount) {
  await retryNetworkOperation(async () => {
    const controller = new AbortController();
    state.activeUploads.set(item.id, controller);
    try {
      const response = await fetch(`/api/transfers/${encodeURIComponent(item.transferId)}/content`, {
        method: "PUT",
        cache: "no-store",
        credentials: "same-origin",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Device-ID": state.currentDevice.id,
          "X-Chunk-Index": String(partIndex),
          "X-Chunk-Count": String(partCount),
          ...(hostMode && state.bootstrap?.host_token ? { "X-Host-Token": state.bootstrap.host_token } : {}),
        },
        body: ciphertext,
      });
      if (!response.ok) {
        let message = `Upload failed (${response.status})`;
        try { message = (await response.json()).error || message; } catch (_error) { /* no-op */ }
        const error = new Error(message);
        error.status = response.status;
        throw error;
      }
    } finally {
      state.activeUploads.delete(item.id);
    }
  }, item);
}

async function retryNetworkOperation(operation, item = null, attempts = 8) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (item?.pauseRequested) throw new DOMException("Transfer paused", "AbortError");
    if (!navigator.onLine) await waitForOnline(item);
    try {
      return await operation();
    } catch (error) {
      lastError = error;
      if (item?.pauseRequested || error.name === "AbortError") throw error;
      if (error.status && error.status < 500 && error.status !== 408 && error.status !== 429) throw error;
      if (attempt === attempts - 1) break;
      item && (item.status = "uploading");
      item && (item.error = "Connection interrupted · retrying safely");
      renderUploadQueue();
      await delay(Math.min(8000, 500 * 2 ** attempt));
    }
  }
  throw lastError || new Error("Transfer could not reconnect.");
}

function waitForOnline(item = null) {
  if (navigator.onLine) return Promise.resolve();
  if (item) {
    item.error = "Waiting for network · upload will resume automatically";
    renderUploadQueue();
  }
  return new Promise((resolve, reject) => {
    let pauseTimer;
    const cleanup = () => {
      window.removeEventListener("online", online);
      window.clearInterval(pauseTimer);
    };
    const online = () => {
      cleanup();
      resolve();
    };
    window.addEventListener("online", online, { once: true });
    const paused = () => Boolean(item?.pauseRequested || item?.paused);
    if (paused()) {
      cleanup();
      reject(new DOMException("Transfer paused", "AbortError"));
      return;
    }
    pauseTimer = window.setInterval(() => {
      if (!paused()) return;
      cleanup();
      reject(new DOMException("Transfer paused", "AbortError"));
    }, 150);
  });
}

function delay(milliseconds) {
  return new Promise((resolve) => window.setTimeout(resolve, milliseconds));
}

async function pauseQueuedUpload(item) {
  if (item.status === "uploading" || item.status === "preparing") {
    item.pauseRequested = true;
    state.activeUploads.get(item.id)?.abort();
    item.status = "paused";
    renderUploadQueue();
    if (item.transferId) {
      try {
        await request(`/api/transfers/${encodeURIComponent(item.transferId)}/pause`, {
          method: "POST",
          body: JSON.stringify({ device_id: state.currentDevice.id }),
        });
      } catch (_error) { /* the stored chunk map still makes retry safe */ }
    }
    return;
  }
  if (["paused", "failed"].includes(item.status)) {
    item.pauseRequested = false;
    item.status = "queued";
    renderUploadQueue();
    const resume = () => {
      if (state.sending) window.setTimeout(resume, 120);
      else sendQueuedFiles();
    };
    resume();
  }
}

function reselectFileForTransfer(transfer) {
  state.selectedRecipientIds = new Set([transfer.recipient_id]);
  state.recipientSelectionTouched = true;
  renderRecipientLists();
  if (!hostMode) setMobileView("send");
  const input = document.getElementById(hostMode ? "host-file-input" : "mobile-file-input");
  input?.click();
  showToast("Choose the same original file; saved encrypted chunks will be skipped automatically");
}

function isMobileBrowser(navigatorRef = navigator) {
  if (typeof navigatorRef.userAgentData?.mobile === "boolean") {
    return navigatorRef.userAgentData.mobile;
  }
  const userAgent = String(navigatorRef.userAgent || "");
  if (/Android|webOS|iPhone|iPad|iPod|IEMobile|Opera Mini|Mobile/i.test(userAgent)) return true;
  return /Macintosh/i.test(userAgent) && Number(navigatorRef.maxTouchPoints || 0) > 1;
}

function shouldUseDesktopSavePicker(navigatorRef = navigator, windowRef = window, preferences = state.downloadPreferences) {
  return Boolean(
    preferences?.askDesktopLocation
    && !isMobileBrowser(navigatorRef)
    && windowRef.isSecureContext
    && typeof windowRef.showSaveFilePicker === "function"
  );
}

function isStorageCapacityError(error) {
  const name = String(error?.name || "");
  const message = String(error?.message || "");
  return name === "QuotaExceededError"
    || name === "NS_ERROR_FILE_NO_DEVICE_SPACE"
    || (name === "RangeError" && /array|allocation|length|memory/i.test(message))
    || /insufficient|not enough|no (?:disk |device )?space|out of (?:disk |storage |device )?(?:space|memory)|quota exceeded|storage full|disk full|file too large/i.test(message);
}

function downloadFailureMessage(error) {
  if (isStorageCapacityError(error)) {
    return "Insufficient storage available. Please free up some space and try again.";
  }
  if (error?.name === "OperationError") {
    return "Integrity verification failed. The file was not saved.";
  }
  if (error?.name === "AbortError") return "Download stopped because access changed";
  return error?.message || "Download failed";
}

function saveBlobWithBrowser(blob, filename) {
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = "noopener";
    anchor.hidden = true;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
  } catch (error) {
    URL.revokeObjectURL(url);
    throw error;
  }
  // Mobile download managers may not consume a Blob URL immediately.
  window.setTimeout(() => URL.revokeObjectURL(url), isMobileBrowser() ? 300000 : 60000);
}

async function acknowledgeIncomingDelivered() {
  if (!state.currentDevice || (!hostMode && !canView())) return;
  const pending = state.transfers.filter(
    (transfer) => transfer.direction === "incoming" && transfer.status === "sent" && !state.deliveredAcks.has(transfer.id),
  );
  for (const transfer of pending) {
    state.deliveredAcks.add(transfer.id);
    try {
      const payload = await request(`/api/transfers/${encodeURIComponent(transfer.id)}/ack`, {
        method: "POST",
        body: JSON.stringify({ device_id: state.currentDevice.id, state: "delivered" }),
      });
      replaceTransfer({ ...payload.transfer, direction: "incoming" });
      if (hostMode) renderHost();
      else renderClient();
    } catch (_error) {
      state.deliveredAcks.delete(transfer.id);
    }
  }
}

async function downloadTransfer(transferId) {
  const transfer = state.transfers.find((item) => item.id === transferId);
  if (!transfer || transfer.direction !== "incoming" || !state.currentDevice) return;
  if (!hostMode && !canView()) {
    showToast("This device is Upload only — downloading is disabled", "error");
    return;
  }
  const active = state.activeDownloads.get(transferId);
  if (active) {
    setDownloadPaused(active, !active.paused);
    renderAllTransferLists();
    showToast(active.paused ? "Download paused safely" : "Download resumed");
    return;
  }
  let saveHandle = null;
  if (transfer.encrypted && shouldUseDesktopSavePicker()) {
    try {
      saveHandle = await window.showSaveFilePicker({ suggestedName: privacyDownloadName(transfer) });
    } catch (error) {
      if (error.name === "AbortError") return;
      showToast(error.message || "Choose a download destination to continue", "error");
      return;
    }
  }
  state.downloadProgress.set(transferId, 0);
  const job = { paused: false, controller: null, resume: null, resumable: transfer.encrypted };
  state.activeDownloads.set(transferId, job);
  renderAllTransferLists();
  try {
    let unlocked = transfer;
    if (transfer.encrypted && !transfer.encryption_unlocked) unlocked = await unlockTransfer(transfer);
    if (transfer.encrypted && !unlocked.encryption_unlocked) {
      throw new Error(unlocked.encryption_error || "This browser cannot unlock the encrypted file key.");
    }
    let blob;
    let acknowledged;
    if (transfer.encrypted) {
      const result = await downloadEncryptedResumable(unlocked, job, saveHandle);
      blob = result.blob;
      acknowledged = result.transfer;
    } else {
      job.controller = new AbortController();
      const response = await fetch(
        `/api/transfers/${encodeURIComponent(transferId)}/download?device_id=${encodeURIComponent(state.currentDevice.id)}`,
        {
          cache: "no-store",
          signal: job.controller.signal,
          headers: hostMode && state.bootstrap?.host_token ? { "X-Host-Token": state.bootstrap.host_token } : {},
        },
      );
      await requireDownloadResponse(response);
      blob = await readPlainResponse(response, unlocked, job);
      await waitForDownloadResume(job);
      const payload = await request(`/api/transfers/${encodeURIComponent(transferId)}/ack`, {
        method: "POST",
        body: JSON.stringify({ device_id: state.currentDevice.id, state: "downloaded" }),
      });
      acknowledged = payload.transfer;
    }
    if (blob) {
      saveBlobWithBrowser(blob, privacyDownloadName(unlocked));
    }
    replaceTransfer({ ...acknowledged, direction: "incoming" });
    showPrivacyToast(
      isMobileBrowser() && blob
        ? `${unlocked.filename} verified · saving to Downloads`
        : `${unlocked.filename} downloaded · integrity verified`,
      isMobileBrowser() && blob
        ? "Encrypted file verified · saving to Downloads"
        : "Encrypted file downloaded · integrity verified",
    );
  } catch (error) {
    if (error.status === 401) showSessionEnded(error.message);
    else if (error.status === 403 && /revoked/i.test(error.message)) showAccessBlocked(state.currentDevice);
    else showToast(downloadFailureMessage(error), "error");
  } finally {
    state.activeDownloads.delete(transferId);
    state.downloadProgress.delete(transferId);
    renderAllTransferLists();
  }
}

async function requireDownloadResponse(response) {
  if (response.ok) return response;
  let message = `Download failed (${response.status})`;
  try { message = (await response.json()).error || message; } catch (_error) { /* no-op */ }
  const error = new Error(message);
  error.status = response.status;
  throw error;
}

function savedDownloadSessions() {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE.downloadSessions) || "{}");
    return value && typeof value === "object" ? value : {};
  } catch (_error) {
    return {};
  }
}

function saveDownloadSession(transferId, token) {
  const sessions = savedDownloadSessions();
  if (token) sessions[transferId] = token;
  else delete sessions[transferId];
  localStorage.setItem(STORAGE.downloadSessions, JSON.stringify(sessions));
}

async function waitForDownloadResume(job) {
  if (!job.paused) return;
  await new Promise((resolve) => { job.resume = resolve; });
  job.resume = null;
}

function setDownloadPaused(job, paused) {
  job.paused = Boolean(paused);
  if (job.paused) {
    if (job.resumable !== false) job.controller?.abort();
    return;
  }
  job.resume?.();
}

async function downloadEncryptedResumable(transfer, job, saveHandle = null) {
  const knownToken = savedDownloadSessions()[transfer.id] || null;
  const sessionPayload = await retryDownloadOperation(
    () => request(`/api/transfers/${encodeURIComponent(transfer.id)}/download-session`, {
      method: "POST",
      body: JSON.stringify({ device_id: state.currentDevice.id, token: knownToken }),
    }),
    job,
  );
  const session = sessionPayload.session;
  const token = session.token;
  saveDownloadSession(transfer.id, token);
  const secret = state.transferSecrets.get(transfer.id);
  if (!secret) throw new Error("The encrypted file key is unavailable in this browser.");
  const plaintextParts = [];
  const writer = saveHandle ? await saveHandle.createWritable() : null;
  let processed = 0;
  try {
    for (let index = 0; index < transfer.encryption.chunk_count; index += 1) {
      await waitForDownloadResume(job);
      const encryptedLength = encryptedChunkLength(transfer.encryption, index);
      const start = index * (transfer.encryption.chunk_size + AES_GCM_TAG_BYTES);
      const end = start + encryptedLength - 1;
      const encryptedChunk = await retryDownloadOperation(async () => {
        job.controller = new AbortController();
        const response = await fetch(
          `/api/transfers/${encodeURIComponent(transfer.id)}/download?device_id=${encodeURIComponent(state.currentDevice.id)}`,
          {
            cache: "no-store",
            signal: job.controller.signal,
            headers: {
              Range: `bytes=${start}-${end}`,
              "X-Download-Session": token,
              ...(hostMode && state.bootstrap?.host_token ? { "X-Host-Token": state.bootstrap.host_token } : {}),
            },
          },
        );
        await requireDownloadResponse(response);
        if (response.status !== 206) throw new Error("Host did not return the requested authenticated chunk.");
        const content = new Uint8Array(await response.arrayBuffer());
        if (content.length !== encryptedLength) throw new Error("Encrypted chunk ended before it was complete.");
        return content;
      }, job);
      await waitForDownloadResume(job);
      const plaintext = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: chunkIv(secret.ivPrefix, index),
          additionalData: encryptedChunkAad(secret.context, index, transfer.encryption.chunk_count),
          tagLength: 128,
        },
        secret.fileKey,
        encryptedChunk,
      );
      await waitForDownloadResume(job);
      const plaintextBytes = new Uint8Array(plaintext);
      if (writer) {
        await waitForDownloadResume(job);
        await writer.write({
          type: "write",
          position: index * transfer.encryption.chunk_size,
          data: plaintextBytes,
        });
      } else {
        plaintextParts.push(plaintextBytes);
      }
      await waitForDownloadResume(job);
      processed += encryptedLength;
      state.downloadProgress.set(
        transfer.id,
        Math.min(100, Math.round((processed / transfer.ciphertext_size) * 100)),
      );
      renderAllTransferLists();
    }
    await waitForDownloadResume(job);
    if (writer) await writer.close();
  } catch (error) {
    if (writer) {
      try { await writer.abort(); } catch (_abortError) { /* no-op */ }
    }
    throw error;
  }
  await waitForDownloadResume(job);
  const completed = await retryDownloadOperation(
    () => request(`/api/transfers/${encodeURIComponent(transfer.id)}/download-session/complete`, {
      method: "POST",
      body: JSON.stringify({ device_id: state.currentDevice.id, token }),
    }),
    job,
  );
  saveDownloadSession(transfer.id, null);
  return {
    blob: writer ? null : new Blob(plaintextParts, { type: secret.metadata.content_type || "application/octet-stream" }),
    transfer: completed.transfer,
  };
}

async function retryDownloadOperation(operation, job, attempts = 8) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    await waitForDownloadResume(job);
    if (!navigator.onLine) {
      try {
        await waitForOnline(job);
      } catch (error) {
        if (error.name === "AbortError" && job.paused) {
          await waitForDownloadResume(job);
          continue;
        }
        throw error;
      }
    }
    try {
      return await operation();
    } catch (error) {
      lastError = error;
      if (error.name === "AbortError" && job.paused) {
        await waitForDownloadResume(job);
        continue;
      }
      if (error.status && error.status < 500 && error.status !== 408 && error.status !== 429) throw error;
      if (attempt === attempts - 1) break;
      showToast("Connection interrupted — download will resume", "error");
      await delay(Math.min(8000, 500 * 2 ** attempt));
    }
  }
  throw lastError || new Error("Download could not reconnect.");
}

async function readPlainResponse(response, transfer, job = null) {
  const total = Number(response.headers.get("Content-Length")) || transfer.size;
  const chunks = [];
  let received = 0;
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    while (true) {
      if (job) await waitForDownloadResume(job);
      const { done, value } = await reader.read();
      if (done) break;
      if (job) await waitForDownloadResume(job);
      chunks.push(value);
      received += value.length;
      state.downloadProgress.set(transfer.id, total ? Math.round((received / total) * 100) : 0);
      renderAllTransferLists();
    }
  } else {
    chunks.push(await response.blob());
    state.downloadProgress.set(transfer.id, 100);
  }
  return new Blob(chunks, { type: transfer.content_type || "application/octet-stream" });
}

function joinBytes(left, right) {
  const joined = new Uint8Array(left.length + right.length);
  joined.set(left, 0);
  joined.set(right, left.length);
  return joined;
}

async function decryptEncryptedResponse(response, transfer) {
  const secret = state.transferSecrets.get(transfer.id);
  if (!secret) throw new Error("The encrypted file key is unavailable in this browser.");
  const encryption = transfer.encryption;
  const plaintextParts = [];
  let pending = new Uint8Array(0);
  let chunkIndex = 0;
  let processed = 0;

  const processAvailable = async () => {
    while (chunkIndex < encryption.chunk_count) {
      const plainLength = chunkIndex === encryption.chunk_count - 1
        ? encryption.original_size - encryption.chunk_size * chunkIndex
        : encryption.chunk_size;
      const encryptedLength = plainLength + AES_GCM_TAG_BYTES;
      if (pending.length < encryptedLength) break;
      const encryptedChunk = pending.slice(0, encryptedLength);
      pending = pending.slice(encryptedLength);
      const plaintext = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: chunkIv(secret.ivPrefix, chunkIndex),
          additionalData: encryptedChunkAad(secret.context, chunkIndex, encryption.chunk_count),
          tagLength: 128,
        },
        secret.fileKey,
        encryptedChunk,
      );
      plaintextParts.push(new Uint8Array(plaintext));
      processed += encryptedLength;
      chunkIndex += 1;
      state.downloadProgress.set(
        transfer.id,
        Math.min(100, Math.round((processed / transfer.ciphertext_size) * 100)),
      );
      renderAllTransferLists();
    }
  };

  if (response.body?.getReader) {
    const reader = response.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      pending = joinBytes(pending, value);
      await processAvailable();
    }
  } else {
    pending = new Uint8Array(await response.arrayBuffer());
    await processAvailable();
  }
  if (chunkIndex !== encryption.chunk_count || pending.length) {
    throw new Error("Encrypted download ended before every authenticated chunk arrived.");
  }
  return new Blob(plaintextParts, { type: secret.metadata.content_type || "application/octet-stream" });
}

function replaceTransfer(updated) {
  const index = state.transfers.findIndex((item) => item.id === updated.id);
  if (index < 0) return;
  const current = state.transfers[index];
  if (updated.encrypted && current.encryption_unlocked && updated.available !== false) {
    updated = {
      ...updated,
      filename: current.filename,
      content_type: current.content_type,
      size: current.size,
      encryption_unlocked: true,
    };
  }
  if (updated.available === false) state.transferSecrets.delete(updated.id);
  state.transfers[index] = { ...current, ...updated };
}

function toggleQueuedSensitivity(id) {
  const item = state.files.find((candidate) => candidate.id === id);
  if (!item || state.sending) return;
  item.sensitive = !item.sensitive;
  renderUploadQueue();
  showToast(item.sensitive ? "File marked sensitive" : "Sensitive flag removed");
}

async function toggleTransferSensitivity(transferId) {
  const transfer = state.transfers.find((candidate) => candidate.id === transferId);
  if (!transfer || !state.currentDevice) return;
  try {
    const payload = await request(`/api/transfers/${encodeURIComponent(transferId)}/sensitive`, {
      method: "POST",
      body: JSON.stringify({
        device_id: state.currentDevice.id,
        sensitive: !transfer.sensitive,
      }),
    });
    replaceTransfer({ ...payload.transfer, direction: transfer.direction });
    renderAllTransferLists();
    showToast(payload.transfer.sensitive ? "Transfer marked sensitive" : "Sensitive flag removed");
  } catch (error) {
    showToast(error.message || "Privacy flag could not be changed", "error");
  }
}

async function revokeTransfer(transferId) {
  const transfer = state.transfers.find((candidate) => candidate.id === transferId);
  if (!transfer || transfer.direction !== "outgoing" || !transfer.available) return;
  if (!window.confirm("Revoke this transfer? Its encrypted payload and wrapped keys will be erased immediately.")) return;
  try {
    const payload = await request(`/api/transfers/${encodeURIComponent(transferId)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ device_id: state.currentDevice.id }),
    });
    replaceTransfer({ ...payload.transfer, direction: "outgoing" });
    renderAllTransferLists();
    showToast("Transfer access revoked and encrypted data erased");
  } catch (error) {
    showToast(error.message || "Transfer could not be revoked", "error");
  }
}

function ensureRecipientStillExists() {
  const available = new Set(
    state.recipients.filter((item) => item.encryption_ready).map((item) => item.id),
  );
  state.selectedRecipientIds = new Set(
    [...state.selectedRecipientIds].filter((id) => available.has(id)),
  );
  if (!state.selectedRecipientIds.size && !state.recipientSelectionTouched) {
    const encryptedRecipients = state.recipients.filter((item) => item.encryption_ready);
    const preferred = encryptedRecipients.find((item) => item.is_host)
      || encryptedRecipients.find((item) => item.online)
      || encryptedRecipients[0];
    if (preferred) state.selectedRecipientIds.add(preferred.id);
  }
}

function selectRecipient(id) {
  if (state.sending) return;
  const recipient = state.recipients.find((item) => item.id === id);
  if (!recipient?.encryption_ready) {
    showToast("This device must reconnect before it can receive encrypted files", "error");
    return;
  }
  if (state.selectedRecipientIds.has(id)) state.selectedRecipientIds.delete(id);
  else state.selectedRecipientIds.add(id);
  state.recipientSelectionTouched = true;
  renderRecipientLists();
  renderEncryptionReadiness();
  renderUploadQueue();
}

function applyPairingPayload(payload) {
  state.bootstrap = { ...state.bootstrap, ...payload };
  state.status = { ...state.status, ...payload };
  if (payload.security) state.bootstrap.security = payload.security;
  renderPairingSecurity();
}

async function togglePairingPin() {
  if (!hostMode) return;
  const enabled = !state.bootstrap?.security?.pin_enabled;
  try {
    const payload = await request("/api/security/pairing-pin", {
      method: "POST",
      body: JSON.stringify({ enabled, rotate: enabled }),
    });
    applyPairingPayload(payload);
    showToast(enabled ? "Pairing PIN enabled and QR link renewed" : "Pairing PIN disabled and QR link renewed");
  } catch (error) {
    showToast(error.message || "Pairing PIN could not be changed", "error");
  }
}

async function rotatePairingPin() {
  if (!hostMode) return;
  try {
    const payload = await request("/api/security/pairing-pin", {
      method: "POST",
      body: JSON.stringify({ enabled: true, rotate: true }),
    });
    applyPairingPayload(payload);
    showToast("Pairing PIN and QR link rotated");
  } catch (error) {
    showToast(error.message || "Pairing PIN could not be rotated", "error");
  }
}

async function rotatePairingLink() {
  if (!hostMode) return;
  try {
    const payload = await request("/api/security/pairing-link", {
      method: "POST",
      body: JSON.stringify({ rotate: true }),
    });
    applyPairingPayload(payload);
    showToast("A new single-use pairing link is ready");
  } catch (error) {
    showToast(error.message || "Pairing link could not be rotated", "error");
  }
}

function renderPairingSecurity() {
  if (!hostMode || !state.bootstrap) return;
  const security = state.bootstrap.security || { pin_enabled: false, pairing_pin: null };
  setText("pairing-pin-state", security.pin_enabled ? "Required for every new pairing request" : "Optional PIN is off");
  setText("host-pairing-pin", security.pairing_pin || "••••••");
  document.getElementById("pairing-pin-value").hidden = !security.pin_enabled;
  document.getElementById("rotate-pairing-pin").hidden = !security.pin_enabled;
  document.getElementById("pairing-pin-toggle").textContent = security.pin_enabled ? "Disable PIN" : "Enable PIN";

  const generation = state.status?.pair_generation ?? state.bootstrap.pair_generation;
  const pairUrl = state.status?.pair_url || state.bootstrap.pair_url;
  if (pairUrl) setText("pair-address", pairUrl);
  if (generation !== undefined && generation !== state.pairGeneration) {
    state.pairGeneration = generation;
    document.querySelectorAll(".host-qr-image").forEach((image) => {
      image.src = `/api/qr.svg?v=${encodeURIComponent(generation)}`;
    });
  }
  const expiresAt = Number(state.status?.pair_expires_at_unix ?? state.bootstrap.pair_expires_at_unix);
  const remaining = Number.isFinite(expiresAt) ? Math.max(0, Math.ceil(expiresAt - Date.now() / 1000)) : 0;
  setText("pair-expiry-label", `Link expires in ${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, "0")}`);
}

function renderHost() {
  const online = state.devices.filter((device) => device.online).length;
  const pendingTrust = state.devices.filter(
    (device) => device.trust_state === "pending" && device.pairing_request_active,
  ).length;
  const incoming = state.transfers.filter(
    (transfer) => transfer.direction === "incoming" && ["sent", "delivered"].includes(transfer.status),
  ).length;
  const delivered = state.transfers.filter(
    (transfer) => transfer.direction === "outgoing" && ["delivered", "downloaded"].includes(transfer.status),
  ).length;
  setText("stat-online", online);
  setText("stat-incoming", incoming);
  setText("stat-delivered", delivered);
  setText("stat-uptime", formatUptime(state.status.uptime_seconds));
  setText("nav-device-count", state.devices.length);
  setText("nav-transfer-count", state.transfers.length);
  setText("devices-banner-count", state.devices.length);
  setText("transfer-banner-count", state.transfers.length);
  setText(
    "online-label",
    pendingTrust
      ? `${online} online · ${pendingTrust} awaiting approval`
      : `${online} device${online === 1 ? "" : "s"} online`,
  );
  setText("pair-address", state.status.pair_url || state.bootstrap.pair_url);
  setText("sidebar-address", stripProtocol(state.status.public_url));
  renderPairingSecurity();
  renderRecentDevices();
  renderDeviceGrid();
  renderRecipientLists();
  renderUploadQueue();
  renderHostTransfers();
  renderStorageControls();
  renderManagement();
}

function renderClient() {
  if (!state.currentDevice) return;
  document.querySelectorAll(".current-device-name").forEach((node) => {
    node.textContent = state.currentDevice.name;
  });
  if (state.bootstrap) {
    setText("mobile-host-name", state.bootstrap.host_name);
  }
  setText("mobile-online-count", state.status?.online_devices ?? 1);
  setText("profile-type", titleCase(state.currentDevice.type));
  setText("profile-trust", "Trusted session");
  setText("profile-ip", state.currentDevice.ip);
  setText("profile-registered", formatDate(state.currentDevice.registered_at));
  setText("profile-pair-method", state.currentDevice.paired_via_qr ? "QR code" : "Browser URL");
  renderClientPermissions();
  const waiting = state.transfers.filter(
    (transfer) => transfer.direction === "incoming" && ["sent", "delivered"].includes(transfer.status),
  ).length;
  setText("mobile-inbox-count", waiting);
  setText("mobile-inbox-summary", waiting ? `${waiting} file${waiting === 1 ? "" : "s"} waiting` : "No waiting files");
  const badge = document.getElementById("bottom-inbox-badge");
  badge.hidden = waiting === 0;
  badge.textContent = String(waiting);
  renderRecipientLists();
  renderUploadQueue();
  renderMobileTransfers();
  renderTransferList(document.getElementById("mobile-recent-transfers"), state.transfers.slice(0, 3), true);
}

function renderClientPermissions() {
  const permission = state.currentDevice.permission || "full";
  const accessCard = document.getElementById("mobile-access-card");
  accessCard.classList.remove("view", "upload", "full");
  accessCard.classList.add(permission);
  setText("mobile-access-label", permissionLabel(permission));
  setText("mobile-access-copy", permissionDescription(permission));
  setText("profile-permission", permissionLabel(permission));

  const uploadAllowed = canUpload();
  const viewAllowed = canView();
  ["mobile-send-shortcut", "bottom-send-button"].forEach((id) => {
    const button = document.getElementById(id);
    button.classList.toggle("permission-disabled", !uploadAllowed);
    button.setAttribute("aria-disabled", String(!uploadAllowed));
  });
  document.getElementById("mobile-send-permission-notice").hidden = uploadAllowed;
  document.getElementById("mobile-compose-card").classList.toggle("permission-locked", !uploadAllowed);
  document.getElementById("mobile-file-input").disabled = !uploadAllowed;

  const incoming = document.getElementById("mobile-incoming-filter");
  const outgoing = document.getElementById("mobile-outgoing-filter");
  incoming.disabled = !viewAllowed;
  outgoing.disabled = !uploadAllowed;
  if (!viewAllowed && state.mobileTransferFilter === "incoming") state.mobileTransferFilter = "outgoing";
  if (!uploadAllowed && state.mobileTransferFilter === "outgoing") state.mobileTransferFilter = "incoming";
  [incoming, outgoing].forEach((button) => {
    button.classList.toggle("active", button.dataset.mobileTransferFilter === state.mobileTransferFilter);
  });
}

function renderRecipientLists() {
  ["host-recipient-list", "mobile-recipient-list"].forEach((id) => {
    const container = document.getElementById(id);
    if (!container) return;
    container.replaceChildren();
    if (!state.recipients.length) {
      const empty = document.createElement("div");
      empty.className = "recipient-empty";
      empty.textContent = "No other registered devices yet. Pair a device first.";
      container.append(empty);
      return;
    }
    const readyRecipients = state.recipients.filter((recipient) => recipient.encryption_ready);
    const selectedReadyCount = readyRecipients.filter(
      (recipient) => state.selectedRecipientIds.has(recipient.id),
    ).length;
    const selectionToolbar = document.createElement("div");
    selectionToolbar.className = "recipient-selection-toolbar";
    const selectionSummary = document.createElement("span");
    selectionSummary.textContent = `${selectedReadyCount} of ${readyRecipients.length} selected`;
    const selectAll = document.createElement("button");
    selectAll.type = "button";
    const allSelected = readyRecipients.length > 0 && selectedReadyCount === readyRecipients.length;
    selectAll.textContent = allSelected ? "Clear" : "Select all";
    selectAll.disabled = state.sending || readyRecipients.length === 0;
    selectAll.addEventListener("click", () => {
      state.selectedRecipientIds = allSelected
        ? new Set()
        : new Set(readyRecipients.map((recipient) => recipient.id));
      state.recipientSelectionTouched = true;
      renderRecipientLists();
      renderEncryptionReadiness();
      renderUploadQueue();
    });
    selectionToolbar.append(selectionSummary, selectAll);
    container.append(selectionToolbar);
    state.recipients.forEach((recipient) => container.append(makeRecipientOption(recipient)));
  });
}

function makeRecipientOption(recipient) {
  const button = document.createElement("button");
  button.type = "button";
  const selected = state.selectedRecipientIds.has(recipient.id);
  button.className = `recipient-option${selected ? " selected" : ""}`;
  button.disabled = !recipient.encryption_ready;
  button.setAttribute("aria-pressed", String(selected));
  button.addEventListener("click", () => selectRecipient(recipient.id));
  button.append(makeAvatar(recipient.type));
  const copy = document.createElement("div");
  const name = document.createElement("strong");
  const status = document.createElement("small");
  const realName = recipient.is_host ? `${recipient.name} · Host` : recipient.name;
  name.textContent = realName;
  status.textContent = !recipient.encryption_ready
    ? "Reconnect required · encryption key missing"
    : recipient.online ? `${titleCase(recipient.type)} · Encrypted` : "Offline · encrypted delivery waits";
  copy.append(name, status);
  const check = document.createElement("span");
  check.className = "recipient-check";
  check.textContent = "✓";
  button.append(copy, check);
  return button;
}

function renderUploadQueue() {
  ["host-upload-queue", "mobile-upload-queue"].forEach((id) => {
    const container = document.getElementById(id);
    if (!container) return;
    container.replaceChildren();
    state.files.forEach((item) => container.append(makeQueueItem(item)));
  });
  const canSend = Boolean(
    state.selectedRecipientIds.size
      && state.encryptionReady
      && [...state.selectedRecipientIds].every((id) => state.recipients.find((recipient) => recipient.id === id)?.encryption_ready)
      && state.files.some((item) => ["queued", "failed", "paused"].includes(item.status))
      && !state.sending
      && (hostMode || canUpload()),
  );
  ["host-send-button", "mobile-send-button"].forEach((id) => {
    const button = document.getElementById(id);
    if (!button) return;
    button.disabled = !canSend;
    const recipientCount = state.selectedRecipientIds.size;
    button.textContent = state.sending
      ? "Encrypting and sending…"
      : recipientCount > 1 ? `Encrypt and send to ${recipientCount} devices` : "Encrypt and send";
  });
}

function makeQueueItem(item) {
  const row = document.createElement("article");
  row.className = `queue-item ${item.status}${item.sensitive ? " sensitive" : ""}`;
  row.append(makeFileKind(item.file.name));
  const copy = document.createElement("div");
  copy.className = "queue-file";
  const name = document.createElement("strong");
  const details = document.createElement("small");
  const alias = genericFilename(item.file.name, `queue:${item.id}`);
  setPrivacyText(name, item.file.name, "fileNames", alias, item.sensitive);
  let realDetails;
  if (item.status === "uploading") {
    realDetails = item.error || `${formatBytes(item.file.size)}${item.recipientName ? ` · To ${item.recipientName}` : ""} · ${formatSpeed(item.speed)}${item.eta !== null ? ` · ${formatEta(item.eta)}` : ""}`;
  } else if (item.status === "paused") {
    realDetails = `${formatBytes(item.file.size)}${item.recipientName ? ` · To ${item.recipientName}` : ""} · Paused safely · tap Resume`;
  } else if (item.status === "sent") {
    realDetails = `${formatBytes(item.file.size)}${item.recipientName ? ` · To ${item.recipientName}` : ""} · ${item.recovery === "duplicate" ? "Already stored · duplicate skipped" : item.recovery === "resumed" ? "Resumed and sent" : "Sent"}`;
  } else if (item.status === "failed") {
    realDetails = item.error || `${item.recipientName ? `To ${item.recipientName} · ` : ""}Failed · tap send to retry`;
  } else {
    realDetails = `${formatBytes(item.file.size)}${item.recipientName ? ` · To ${item.recipientName}` : ""} · ${titleCase(item.status)}`;
  }
  setPrivacyText(details, realDetails, "metadata", "Transfer details hidden");
  copy.append(name, details);
  const actions = document.createElement("div");
  actions.className = "queue-actions";
  actions.append(makeSensitivityButton(item.sensitive, () => toggleQueuedSensitivity(item.id), "file"));
  if (["preparing", "uploading", "paused", "failed"].includes(item.status)) {
    const pause = document.createElement("button");
    pause.type = "button";
    pause.className = "queue-pause";
    pause.textContent = ["paused", "failed"].includes(item.status) ? "Resume" : "Pause";
    pause.addEventListener("click", () => pauseQueuedUpload(item));
    actions.append(pause);
  }
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "queue-remove";
  const accessibleName = privacyShouldHide("fileNames", item.sensitive) ? alias : item.file.name;
  remove.setAttribute("aria-label", `${item.status === "uploading" ? "Cancel" : "Remove"} ${accessibleName}`);
  remove.textContent = item.status === "sent" ? "✓" : "×";
  remove.disabled = item.status === "sent";
  remove.addEventListener("click", () => removeQueuedFile(item.id));
  actions.append(remove);
  row.append(copy, actions);
  if (["uploading", "preparing", "paused", "sent"].includes(item.status)) {
    const progress = document.createElement("div");
    progress.className = "queue-progress";
    const track = document.createElement("div");
    track.className = "progress-track";
    const fill = document.createElement("div");
    fill.className = "progress-fill";
    fill.style.width = `${item.progress}%`;
    track.append(fill);
    const label = document.createElement("span");
    label.textContent = `${item.progress}%`;
    progress.append(track, label);
    row.append(progress);
  }
  return row;
}

function renderHostTransfers() {
  const filtered = state.transfers.filter(
    (transfer) => state.hostTransferFilter === "all" || transfer.direction === state.hostTransferFilter,
  );
  renderTransferList(document.getElementById("host-transfer-list"), filtered, false);
}

function transferMatchesHistoryStatus(transfer) {
  if (state.historyStatusFilter === "all") return true;
  if (state.historyStatusFilter === "active") return transfer.available !== false && !["failed", "paused"].includes(transfer.status);
  if (state.historyStatusFilter === "completed") return ["sent", "delivered", "downloaded"].includes(transfer.status);
  if (state.historyStatusFilter === "failed") return ["failed", "paused"].includes(transfer.status);
  if (state.historyStatusFilter === "unavailable") return transfer.available === false || transfer.lifecycle_state !== "available";
  return true;
}

function renderManagement() {
  if (!hostMode) return;
  const query = state.historySearch.trim().toLowerCase();
  const filtered = state.transfers.filter((transfer) => {
    if (state.historyDirectionFilter !== "all" && transfer.direction !== state.historyDirectionFilter) return false;
    if (!transferMatchesHistoryStatus(transfer)) return false;
    if (!query) return true;
    return [transfer.filename, transfer.sender_name, transfer.recipient_name, transfer.status, transfer.lifecycle_state]
      .some((value) => String(value || "").toLowerCase().includes(query));
  });
  setText("management-total-count", state.transfers.length);
  setText("management-transfer-count", state.transfers.length);
  setText("management-stored-count", state.transfers.filter((transfer) => transfer.available !== false).length);
  setText("management-device-count", state.devices.length);
  setText("management-security-count", state.activity.filter((event) => event.category === "security").length);
  renderTransferList(document.getElementById("history-transfer-list"), filtered, false);
  renderActivityTimeline();
  renderActivityNotificationBadge();
}

function renderActivityTimeline() {
  const container = document.getElementById("activity-list");
  if (!container) return;
  const events = state.activity.filter(
    (event) => state.activityCategoryFilter === "all" || event.category === state.activityCategoryFilter,
  );
  container.replaceChildren();
  if (!events.length) {
    container.append(emptyState("No activity to show", "New transfer, device and security events will appear here."));
    return;
  }
  events.forEach((event) => {
    const row = document.createElement("article");
    row.className = `activity-item ${event.severity || "info"}`;
    const dot = document.createElement("i");
    dot.setAttribute("aria-hidden", "true");
    const copy = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = event.message;
    const meta = document.createElement("small");
    meta.textContent = `${titleCase(event.category)} · ${relativeTime(event.created_at_unix)}`;
    copy.append(title, meta);
    row.append(dot, copy);
    container.append(row);
  });
}

function renderActivityNotificationBadge() {
  const badge = document.getElementById("activity-unread");
  if (!badge) return;
  if (state.currentHostView === "management" && state.activity.length) {
    localStorage.setItem(STORAGE.activitySeen, String(state.activity[0].created_at_unix || Date.now() / 1000));
  }
  const seen = Number(localStorage.getItem(STORAGE.activitySeen) || 0);
  const unread = state.currentHostView === "management"
    ? 0
    : state.activity.filter((event) => Number(event.created_at_unix) > seen).length;
  badge.hidden = unread === 0;
  badge.textContent = unread > 99 ? "99+" : String(unread);
  setText("nav-activity-count", unread);
}

async function deleteTransfer(transferId) {
  const transfer = state.transfers.find((item) => item.id === transferId);
  if (!transfer || !hostMode) return;
  const label = state.privacy.active ? "this transfer" : `“${transfer.filename}”`;
  if (!window.confirm(`Delete ${label}? Its stored ciphertext and history record will be permanently removed.`)) return;
  try {
    await request(`/api/transfers/${encodeURIComponent(transferId)}`, { method: "DELETE" });
    state.transferSecrets.delete(transferId);
    saveDownloadSession(transferId, null);
    showToast("Transfer and stored ciphertext deleted");
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Transfer could not be deleted", "error");
  }
}

async function clearTransferHistory(scope, button) {
  const descriptions = {
    completed: "all downloaded transfer records and their stored ciphertext",
    failed: "all failed and paused transfer records",
    all: "every transfer record and every stored payload",
  };
  if (state.activeDownloads.size || state.activeUploads.size) {
    showToast("Finish or cancel active transfers before clearing history", "error");
    return;
  }
  if (!descriptions[scope] || !window.confirm(`Clear ${descriptions[scope]}? This cannot be undone.`)) return;
  button.disabled = true;
  try {
    const payload = await request("/api/transfers/clear", {
      method: "POST",
      body: JSON.stringify({ scope }),
    });
    (payload.deleted_ids || []).forEach((transferId) => {
      state.transferSecrets.delete(transferId);
      saveDownloadSession(transferId, null);
    });
    showToast(`${payload.deleted} transfer record${payload.deleted === 1 ? "" : "s"} cleared`);
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Transfer history could not be cleared", "error");
  } finally {
    button.disabled = false;
  }
}

async function clearActivityHistory() {
  if (!window.confirm("Clear the activity timeline? Transfer and device records will remain unchanged.")) return;
  try {
    await request("/api/activity/clear", { method: "POST", body: JSON.stringify({}) });
    showToast("Activity timeline cleared");
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Activity could not be cleared", "error");
  }
}

function renderMobileTransfers() {
  const filtered = state.transfers.filter((transfer) => transfer.direction === state.mobileTransferFilter);
  renderTransferList(document.getElementById("mobile-transfer-list"), filtered, false);
}

function renderAllTransferLists() {
  if (hostMode) renderHostTransfers();
  else {
    renderMobileTransfers();
    renderTransferList(document.getElementById("mobile-recent-transfers"), state.transfers.slice(0, 3), true);
  }
}

function renderTransferList(container, transfers, compact) {
  if (!container) return;
  container.replaceChildren();
  if (!transfers.length) {
    const empty = emptyState(
      "No transfers yet",
      compact ? "Files you send or receive will appear here." : "Choose recipients and send your first file.",
    );
    empty.classList.add("transfer-empty");
    container.append(empty);
    return;
  }
  transfers.forEach((transfer) => container.append(makeTransferItem(transfer, compact)));
}

function makeTransferItem(transfer, compact) {
  const row = document.createElement("article");
  row.className = `transfer-item ${transfer.direction}${transfer.sensitive ? " sensitive" : ""}${transfer.available === false ? " unavailable" : ""}`;
  row.append(makeFileKind(transfer.filename));
  const copy = document.createElement("div");
  copy.className = "transfer-copy";
  const name = document.createElement("strong");
  const alias = genericFilename(transfer.filename, `transfer:${transfer.id}`);
  setPrivacyText(name, transfer.filename, "fileNames", alias, transfer.sensitive);
  const details = document.createElement("small");
  const peer = transfer.direction === "incoming" ? `From ${transfer.sender_name}` : `To ${transfer.recipient_name}`;
  const meta = `${formatBytes(transfer.size)} · ${relativeTime(transfer.created_at_unix)}`;
  const metaNode = document.createElement("span");
  setPrivacyText(metaNode, meta, "metadata", "Details hidden");
  details.append(document.createTextNode(`${peer} · `), metaNode);
  const status = document.createElement("span");
  status.className = `transfer-status ${transfer.lifecycle_state !== "available" ? transfer.lifecycle_state : transfer.status}`;
  status.textContent = transfer.lifecycle_state !== "available"
    ? lifecycleStateLabel(transfer.lifecycle_state)
    : statusLabel(transfer.status);
  copy.append(name, details, status);
  if (transfer.encrypted) {
    const badges = document.createElement("div");
    badges.className = "transfer-security-badges";
    const encrypted = document.createElement("span");
    encrypted.className = "crypto-badge";
    encrypted.textContent = transfer.encryption_unlocked ? "E2E encrypted" : "Encrypted";
    badges.append(encrypted);
    if (transfer.filename_encrypted) {
      const filename = document.createElement("span");
      filename.className = "crypto-badge";
      filename.textContent = "Filename protected";
      badges.append(filename);
    }
    const reliability = document.createElement("span");
    reliability.className = "crypto-badge";
    const reliabilityCopy = transfer.resumable
      ? `${transfer.uploaded_chunks}/${transfer.chunk_count} chunks saved`
      : transfer.integrity_state === "verified" ? "Recovery verified" : "Migrated ciphertext";
    setPrivacyText(reliability, reliabilityCopy, "metadata", "Recovery protected", transfer.sensitive);
    badges.append(reliability);
    const lifecycle = document.createElement("span");
    lifecycle.className = `lifecycle-badge ${transfer.lifecycle_state}`;
    setPrivacyText(
      lifecycle,
      transferLifecycleSummary(transfer),
      "metadata",
      transfer.lifecycle_state === "available" ? "Lifecycle protected" : lifecycleStateLabel(transfer.lifecycle_state),
    );
    badges.append(lifecycle);
    copy.append(badges);
  }
  row.append(copy);
  const actions = document.createElement("div");
  actions.className = "transfer-actions";
  actions.append(makeSensitivityButton(transfer.sensitive, () => toggleTransferSensitivity(transfer.id), "transfer"));
  const downloading = state.downloadProgress.has(transfer.id);
  const downloadJob = state.activeDownloads.get(transfer.id);
  if (
    transfer.direction === "incoming"
    && transfer.available !== false
    && (hostMode || canView())
    && !["preparing", "uploading", "paused", "failed"].includes(transfer.status)
  ) {
    const action = document.createElement("button");
    action.type = "button";
    action.className = "transfer-action";
    action.disabled = false;
    action.textContent = downloading
      ? `${downloadJob?.paused ? "Resume" : "Pause"} ${state.downloadProgress.get(transfer.id)}%`
      : transfer.status === "downloaded" ? "Again" : "Download";
    action.addEventListener("click", () => downloadTransfer(transfer.id));
    actions.append(action);
  }
  if (!compact && transfer.direction === "outgoing" && transfer.available !== false) {
    if (transfer.resumable) {
      const resume = document.createElement("button");
      resume.type = "button";
      resume.className = "transfer-action";
      resume.textContent = "Reselect file";
      resume.addEventListener("click", () => reselectFileForTransfer(transfer));
      actions.append(resume);
    }
    const revoke = document.createElement("button");
    revoke.type = "button";
    revoke.className = "transfer-action revoke-transfer";
    revoke.textContent = "Revoke";
    revoke.addEventListener("click", () => revokeTransfer(transfer.id));
    actions.append(revoke);
  }
  if (!compact && hostMode) {
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "transfer-action delete-transfer";
    remove.textContent = "Delete";
    remove.disabled = downloading || ["preparing", "uploading"].includes(transfer.status);
    if (remove.disabled) remove.title = "Pause or finish the active transfer before deleting it";
    remove.addEventListener("click", () => deleteTransfer(transfer.id));
    actions.append(remove);
  }
  row.append(actions);
  const progressValue = downloading ? state.downloadProgress.get(transfer.id) : transfer.progress;
  if (!compact && (transfer.status === "uploading" || downloading)) {
    const progress = document.createElement("div");
    progress.className = "transfer-item-progress";
    const track = document.createElement("div");
    track.className = "progress-track";
    const fill = document.createElement("div");
    fill.className = "progress-fill";
    fill.classList.toggle("paused", Boolean(downloadJob?.paused));
    fill.style.width = `${progressValue}%`;
    track.append(fill);
    progress.append(track);
    row.append(progress);
  }
  return row;
}

function makeSensitivityButton(active, handler, noun) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = `sensitivity-button${active ? " active" : ""}`;
  button.setAttribute("aria-pressed", String(active));
  button.setAttribute("aria-label", active ? `Remove sensitive flag from this ${noun}` : `Mark this ${noun} sensitive`);
  button.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="M9.5 12.5 11 14l3.5-4"/></svg>';
  button.addEventListener("click", handler);
  return button;
}

function renderRecentDevices() {
  const container = document.getElementById("recent-device-list");
  container.replaceChildren();
  const recent = state.devices.filter((device) => !device.revoked).slice(0, 4);
  if (!recent.length) {
    container.append(emptyState("No devices yet", "Scan the pairing QR to register the first one."));
    return;
  }
  recent.forEach((device) => container.append(makeDeviceRow(device)));
}

function renderDeviceGrid() {
  const container = document.getElementById("device-grid");
  container.replaceChildren();
  const filtered = state.devices.filter((device) => {
    if (state.deviceFilter === "online") return device.online;
    if (state.deviceFilter === "offline") return !device.online && !device.revoked;
    if (state.deviceFilter === "pending") return device.trust_state === "pending";
    if (state.deviceFilter === "revoked") return device.revoked;
    return true;
  });
  if (!filtered.length) {
    const description = state.devices.length
      ? `No ${state.deviceFilter} devices right now.`
      : "Pair a phone, tablet, or computer to see it here.";
    container.append(emptyState("Nothing to show", description));
    return;
  }
  filtered.forEach((device) => container.append(makeDeviceCard(device)));
}

function makeDeviceRow(device) {
  const row = document.createElement("article");
  row.className = "device-row";
  const main = document.createElement("div");
  main.className = "device-main";
  main.append(makeAvatar(device.type));
  const identity = document.createElement("div");
  const name = document.createElement("strong");
  name.textContent = device.name;
  const detail = document.createElement("small");
  detail.textContent = `${titleCase(device.type)} · ${device.ip}`;
  identity.append(name, detail);
  main.append(identity);
  const seen = document.createElement("span");
  seen.className = "device-meta";
  seen.textContent = device.trust_state === "pending"
    ? device.pairing_request_active ? "Approval requested" : "Fresh QR required"
    : device.online ? "Active just now" : `Seen ${relativeTime(device.last_seen_unix)}`;
  row.append(main, seen, presenceLabel(device.online, device.revoked, device.trust_state));
  return row;
}

function replaceDevice(updated) {
  const index = state.devices.findIndex((device) => device.id === updated.id);
  if (index >= 0) state.devices[index] = { ...state.devices[index], ...updated };
}

async function updateDevicePermission(deviceId, permission, button) {
  if (!hostMode || !state.bootstrap?.host_token) return;
  button.disabled = true;
  try {
    const payload = await request(`/api/devices/${encodeURIComponent(deviceId)}/permission`, {
      method: "POST",
      headers: { "X-Host-Token": state.bootstrap.host_token },
      body: JSON.stringify({ permission }),
    });
    replaceDevice(payload.device);
    renderDeviceGrid();
    renderRecentDevices();
    showToast(`${payload.device.name} now has ${permissionLabel(payload.device.permission)}`);
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Permission could not be changed", "error");
    renderDeviceGrid();
  }
}

async function approveDevice(deviceId, button) {
  if (!hostMode || !state.bootstrap?.host_token) return;
  button.disabled = true;
  button.textContent = "Approving…";
  try {
    const payload = await request(`/api/devices/${encodeURIComponent(deviceId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ approved: true }),
    });
    replaceDevice(payload.device);
    renderDeviceGrid();
    renderRecentDevices();
    showToast(`${payload.device.name} approved as a trusted device`);
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Device could not be approved", "error");
    renderDeviceGrid();
  }
}

function openRevokeModal(device) {
  state.pendingRevokeDeviceId = device.id;
  setText("revoke-device-name", device.name);
  const pending = device.trust_state === "pending";
  setText("revoke-modal-title", pending ? "Decline this request?" : "Revoke this device?");
  const copy = document.getElementById("revoke-modal-copy");
  copy.replaceChildren();
  const strong = document.createElement("strong");
  strong.id = "revoke-device-name";
  strong.textContent = device.name;
  copy.append(
    strong,
    document.createTextNode(
      pending
        ? " will be blocked. It must be restored and scan a fresh QR code before requesting approval again."
        : " will immediately lose its trusted session and transfer access. Its record and history remain on the host.",
    ),
  );
  document.getElementById("revoke-confirm").textContent = pending ? "Decline request" : "Revoke access";
  document.getElementById("revoke-modal").hidden = false;
  document.getElementById("revoke-confirm").focus();
}

function closeRevokeModal() {
  state.pendingRevokeDeviceId = null;
  document.getElementById("revoke-modal").hidden = true;
}

async function confirmDeviceRevoke() {
  const deviceId = state.pendingRevokeDeviceId;
  if (!deviceId) return;
  const button = document.getElementById("revoke-confirm");
  button.disabled = true;
  button.textContent = "Revoking…";
  try {
    await setDeviceRevoked(deviceId, true);
    closeRevokeModal();
  } finally {
    button.disabled = false;
    button.textContent = "Revoke access";
  }
}

async function setDeviceRevoked(deviceId, revoked, button = null) {
  if (!hostMode || !state.bootstrap?.host_token) return;
  if (button) button.disabled = true;
  try {
    const payload = await request(`/api/devices/${encodeURIComponent(deviceId)}/revoke`, {
      method: "POST",
      headers: { "X-Host-Token": state.bootstrap.host_token },
      body: JSON.stringify({ revoked }),
    });
    replaceDevice(payload.device);
    renderDeviceGrid();
    renderRecentDevices();
    showToast(
      revoked
        ? `${payload.device.name} access revoked`
        : `${payload.device.name} moved to secure pairing — scan a fresh QR to request approval`,
    );
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Device access could not be changed", "error");
    renderDeviceGrid();
  } finally {
    if (button) button.disabled = false;
  }
}

async function removeDevice(deviceId) {
  const device = state.devices.find((item) => item.id === deviceId);
  if (!device || !hostMode) return;
  if (!window.confirm(`Permanently remove “${device.name}”? Its trusted session will stop immediately. Existing transfer history will keep the recorded device name.`)) return;
  try {
    await request(`/api/devices/${encodeURIComponent(deviceId)}`, { method: "DELETE" });
    showToast(`${device.name} removed from device management`);
    await refreshHost();
  } catch (error) {
    showToast(error.message || "Device could not be removed", "error");
  }
}

function makeDeviceCard(device) {
  const card = document.createElement("article");
  card.className = `device-card ${device.type}${device.revoked ? " revoked" : ""}${device.trust_state === "pending" ? " pending" : ""}`;
  const head = document.createElement("div");
  head.className = "device-card-head";
  head.append(makeAvatar(device.type), presenceLabel(device.online, device.revoked, device.trust_state));
  const title = document.createElement("h3");
  title.textContent = device.name;
  const type = document.createElement("p");
  type.textContent = `${device.type} device`;
  const badge = document.createElement("span");
  badge.className = `permission-badge ${device.revoked ? "revoked" : device.trust_state === "pending" ? "pending" : device.permission}`;
  badge.textContent = device.revoked ? "Revoked" : device.trust_state === "pending" ? "Pending trust" : permissionLabel(device.permission);
  const details = document.createElement("dl");
  details.className = "device-details";
  details.append(detailPair("IP address", device.ip));
  details.append(detailPair("Last active", device.online ? "Just now" : relativeTime(device.last_seen_unix)));
  details.append(detailPair("Registered", formatDate(device.registered_at)));
  const pairTag = document.createElement("span");
  pairTag.className = "pair-tag";
  pairTag.textContent = device.trust_state === "pending"
    ? device.pairing_request_active ? "◷ Approval requested" : "⌁ Fresh QR scan required"
    : device.paired_via_qr ? "✓ Trusted through QR" : "↗ Migrated device";

  const permissionBlock = document.createElement("div");
  permissionBlock.className = "device-permission-block";
  const permissionTitle = document.createElement("span");
  permissionTitle.textContent = "Transfer permission";
  const permissionControl = document.createElement("div");
  permissionControl.className = "device-permission-control";
  [["view", "View"], ["upload", "Upload"], ["full", "Full"]].forEach(([value, label]) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = label;
    button.classList.toggle("active", device.permission === value);
    button.disabled = device.trust_state !== "trusted";
    button.setAttribute("aria-label", `Set ${device.name} to ${permissionLabel(value)}`);
    button.addEventListener("click", () => updateDevicePermission(device.id, value, button));
    permissionControl.append(button);
  });
  permissionBlock.append(permissionTitle, permissionControl);

  const footer = document.createElement("div");
  footer.className = "device-access-footer";
  const explanation = document.createElement("small");
  explanation.textContent = device.revoked
    ? "Restore sends it back to secure pairing"
    : device.trust_state === "pending"
      ? device.pairing_request_active ? "Verify name, type and IP before approval" : "Waiting for this browser to scan a fresh QR"
      : permissionDescription(device.permission);
  footer.append(explanation);
  if (device.trust_state === "pending" && device.pairing_request_active) {
    const approve = document.createElement("button");
    approve.type = "button";
    approve.className = "approve-button";
    approve.textContent = "Approve";
    approve.addEventListener("click", () => approveDevice(device.id, approve));
    const decline = document.createElement("button");
    decline.type = "button";
    decline.className = "revoke-button";
    decline.textContent = "Decline";
    decline.addEventListener("click", () => openRevokeModal(device));
    const actions = document.createElement("div");
    actions.className = "trust-card-actions";
    actions.append(approve, decline);
    footer.append(actions);
  } else {
    const accessButton = document.createElement("button");
    accessButton.type = "button";
    accessButton.className = device.revoked ? "restore-button" : "revoke-button";
    accessButton.textContent = device.revoked ? "Restore to pairing" : "Revoke";
    if (device.revoked) accessButton.addEventListener("click", () => setDeviceRevoked(device.id, false, accessButton));
    else accessButton.addEventListener("click", () => openRevokeModal(device));
    footer.append(accessButton);
  }
  const removeDeviceButton = document.createElement("button");
  removeDeviceButton.type = "button";
  removeDeviceButton.className = "text-button remove-device-button";
  removeDeviceButton.textContent = "Remove";
  removeDeviceButton.addEventListener("click", () => removeDevice(device.id));
  footer.append(removeDeviceButton);

  card.append(head, title, type, badge, details, pairTag, permissionBlock, footer);
  return card;
}

function presenceLabel(online, revoked = false, trustState = "trusted") {
  const presence = document.createElement("span");
  const pending = trustState === "pending";
  presence.className = `presence-label${online ? " online" : ""}${revoked ? " revoked" : ""}${pending ? " pending" : ""}`;
  const dot = document.createElement("span");
  dot.className = `status-dot${online ? " online" : ""}`;
  presence.append(dot, document.createTextNode(revoked ? "Revoked" : pending ? "Pending" : online ? "Online" : "Offline"));
  return presence;
}

function detailPair(term, description, category = null, replacement = "Hidden") {
  const row = document.createElement("div");
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = term;
  if (category) setPrivacyText(dd, description, category, replacement);
  else dd.textContent = description;
  row.append(dt, dd);
  return row;
}

function makeAvatar(type) {
  const avatar = document.createElement("span");
  avatar.className = `device-avatar ${type}`;
  avatar.innerHTML = deviceIcon(type);
  return avatar;
}

function makeFileKind(filename) {
  const kind = document.createElement("span");
  kind.className = "file-kind";
  const extension = filename.split(".").pop()?.toLowerCase();
  if (["jpg", "jpeg", "png", "gif", "webp", "svg"].includes(extension)) {
    kind.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8" cy="9" r="1.5"/><path d="m4 17 5-5 4 4 2-2 5 5"/></svg>';
  } else if (["mp4", "mov", "mkv", "webm", "avi"].includes(extension)) {
    kind.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="14" height="14" rx="2"/><path d="m17 10 4-2v8l-4-2z"/></svg>';
  } else {
    kind.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 2h8l4 4v16H6z"/><path d="M14 2v5h5M9 13h6M9 17h6"/></svg>';
  }
  return kind;
}

function deviceIcon(type) {
  if (type === "mobile") return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M10 5h4M11 19h2"/></svg>';
  if (type === "tablet") return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="3" width="14" height="18" rx="2"/><circle cx="12" cy="17.5" r=".7"/></svg>';
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></svg>';
}

function emptyState(title, description) {
  const node = document.createElement("div");
  node.className = "empty-state";
  node.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7h11l-3-3M18 7l-3 3M17 17H6l3 3M6 17l3-3"/></svg>';
  const strong = document.createElement("strong");
  strong.textContent = title;
  const paragraph = document.createElement("p");
  paragraph.textContent = description;
  node.append(strong, paragraph);
  return node;
}

function detectDeviceType() {
  const ua = navigator.userAgent.toLowerCase();
  if (/ipad|tablet|kindle|silk/.test(ua)) return "tablet";
  if (/android|iphone|ipod|mobile/.test(ua)) return "mobile";
  return "desktop";
}

function suggestedDeviceName() {
  const ua = navigator.userAgent;
  if (/iPad/i.test(ua)) return "My iPad";
  if (/iPhone/i.test(ua)) return "My iPhone";
  if (/Android/i.test(ua) && /Mobile/i.test(ua)) return "My Android Phone";
  if (/Android/i.test(ua)) return "My Android Tablet";
  if (/Windows/i.test(ua)) return "My Windows PC";
  if (/Macintosh|Mac OS/i.test(ua)) return "My Mac";
  if (/Linux/i.test(ua)) return "My Linux PC";
  return "My Device";
}

function statusLabel(status) {
  const labels = {
    preparing: "Preparing",
    uploading: "Uploading",
    paused: "Paused · resumable",
    sent: "Sent",
    delivered: "Delivered",
    downloaded: "Downloaded",
    failed: "Failed",
  };
  return labels[status] || titleCase(status);
}

function lifecycleStateLabel(value) {
  return {
    expired: "Expired",
    destroyed: "Self-destructed",
    revoked: "Access revoked",
    cleaned: "Retention cleaned",
  }[value] || titleCase(value);
}

function transferLifecycleSummary(transfer) {
  if (transfer.lifecycle_state !== "available") return lifecycleStateLabel(transfer.lifecycle_state);
  if (transfer.self_destruct) return "Self-destruct after download";
  if (transfer.download_limit) {
    return `${transfer.downloads_remaining} of ${transfer.download_limit} downloads left`;
  }
  if (transfer.expires_at_unix) {
    const seconds = Math.max(0, transfer.expires_at_unix - Date.now() / 1000);
    if (seconds < 3600) return `Expires in ${Math.max(1, Math.ceil(seconds / 60))}m`;
    if (seconds < 86400) return `Expires in ${Math.ceil(seconds / 3600)}h`;
    return `Expires in ${Math.ceil(seconds / 86400)}d`;
  }
  return "No expiry";
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return bytes === 0 ? "0 B" : "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** index;
  return `${value >= 10 || index === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
}

function formatSpeed(bytesPerSecond) {
  return bytesPerSecond > 0 ? `${formatBytes(bytesPerSecond)}/s` : "Starting…";
}

function formatEta(seconds) {
  if (!Number.isFinite(seconds)) return "";
  if (seconds < 60) return `${Math.max(1, Math.ceil(seconds))}s left`;
  return `${Math.ceil(seconds / 60)}m left`;
}

function formatUptime(seconds) {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h`;
  return `${Math.floor(seconds / 86400)}d`;
}

function relativeTime(timestamp) {
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - timestamp));
  if (seconds < 60) return "moments ago";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Unknown";
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" }).format(date);
}

function titleCase(value) {
  return value ? value[0].toUpperCase() + value.slice(1) : "Unknown";
}

function stripProtocol(value) {
  return value.replace(/^https?:\/\//, "");
}

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) node.textContent = value;
}

function toggleTheme() {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  localStorage.setItem(STORAGE.theme, next);
}

async function copyNetworkAddress(pairing = false) {
  const value = pairing
    ? state.status?.pair_url || state.bootstrap?.pair_url
    : state.status?.public_url || state.bootstrap?.public_url;
  if (!value) return;
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(value);
    else legacyCopy(value);
    showToast(pairing ? "Single-use pairing address copied" : "Network address copied");
  } catch (_error) {
    legacyCopy(value);
    showToast(pairing ? "Single-use pairing address copied" : "Network address copied");
  }
}

function legacyCopy(value) {
  const input = document.createElement("textarea");
  input.value = value;
  input.setAttribute("readonly", "");
  input.style.position = "fixed";
  input.style.opacity = "0";
  document.body.append(input);
  input.select();
  document.execCommand("copy");
  input.remove();
}

function showToast(message, type = "success") {
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.textContent = message;
  document.getElementById("toast-region").append(toast);
  window.setTimeout(() => toast.remove(), 3100);
}

function connectionLost(error) {
  if (state.apiOnline) {
    state.apiOnline = false;
    showToast("Connection interrupted — retrying automatically", "error");
  }
  console.warn(error);
}

function connectionRestored() {
  if (!state.apiOnline) showToast("Connection restored");
  state.apiOnline = true;
}

function handleFatalError(error) {
  markReady();
  showToast(error.message || "LAN Share could not start", "error");
  console.error(error);
}
