"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { webcrypto } = require("crypto");

const storage = new Map();
const context = vm.createContext({
  console,
  crypto: webcrypto,
  TextEncoder,
  TextDecoder,
  URLSearchParams,
  Blob,
  File,
  Response,
  Uint8Array,
  ArrayBuffer,
  DataView,
  DOMException,
  JSON,
  Math,
  Date,
  Map,
  Set,
  Promise,
  performance,
  btoa,
  atob,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  navigator: { userAgent: "LAN Share crypto test" },
  localStorage: {
    getItem(key) { return storage.has(key) ? storage.get(key) : null; },
    setItem(key, value) { storage.set(key, String(value)); },
    removeItem(key) { storage.delete(key); },
  },
  document: {
    documentElement: { dataset: {} },
    addEventListener() {},
    getElementById() { return null; },
    querySelectorAll() { return []; },
  },
  window: {
    isSecureContext: true,
    location: { search: "" },
    addEventListener() {},
    confirm() { return true; },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    scrollTo() {},
  },
});
context.window.crypto = webcrypto;

const appPath = path.join(__dirname, "..", "static", "app.js");
vm.runInContext(fs.readFileSync(appPath, "utf8"), context, { filename: appPath });

const testSource = `
(async () => {
  const senderIdentity = await ensureEncryptionIdentity();
  state.currentDevice = {
    id: "11111111-1111-4111-8111-111111111111",
    name: "Sender",
    encryption_key_id: "sender-key-id",
    encryption_ready: true,
  };
  state.encryptionReady = true;
  const recoveryPassword = "correct-horse-battery-staple";
  const recoveryBackup = await createEncryptedKeyRecovery(senderIdentity, state.currentDevice, recoveryPassword);
  const recoverySerialized = JSON.stringify(recoveryBackup);
  const recoveryHidesPrivateKey = !recoverySerialized.includes(senderIdentity.privateJwk.d)
    && !Object.hasOwn(recoveryBackup, "private_jwk");
  const recoveredIdentity = await decryptKeyRecovery(
    recoveryBackup,
    recoveryPassword,
    state.currentDevice.id,
  );
  const recoveryRoundTrip = recoveredIdentity.privateJwk.d === senderIdentity.privateJwk.d
    && recoveredIdentity.publicJwk.x === senderIdentity.publicJwk.x;
  let wrongRecoveryPasswordRejected = false;
  try {
    await decryptKeyRecovery(recoveryBackup, "definitely-wrong-password", state.currentDevice.id);
  } catch (_error) {
    wrongRecoveryPasswordRejected = true;
  }
  let wrongDeviceRecoveryRejected = false;
  try {
    await decryptKeyRecovery(
      recoveryBackup,
      recoveryPassword,
      "99999999-9999-4999-8999-999999999999",
    );
  } catch (_error) {
    wrongDeviceRecoveryRejected = true;
  }
  const recipientPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"],
  );
  const recipientPublic = await crypto.subtle.exportKey("jwk", recipientPair.publicKey);
  const recipientPrivate = await crypto.subtle.exportKey("jwk", recipientPair.privateKey);
  const recipient = {
    id: "22222222-2222-4222-8222-222222222222",
    name: "Recipient",
    encryption_key_id: "recipient-key-id",
    encryption_public_key: recipientPublic,
    encryption_ready: true,
  };
  const original = "Browser-side AES-GCM integrity test";
  const file = new File([original], "Confidential_Budget_2026.txt", { type: "text/plain" });
  const secondFile = new File(["second file"], "Roadmap.txt", { type: "text/plain" });
  const secondRecipient = {
    id: "44444444-4444-4444-8444-444444444444",
    name: "Second recipient",
    encryption_ready: true,
  };
  const fanoutSources = [
    { id: "source-a", file, status: "queued", progress: 0, transferId: null },
    { id: "source-b", file: secondFile, status: "queued", progress: 0, transferId: null },
  ];
  const fanoutJobs = expandRecipientJobs(fanoutSources, [recipient, secondRecipient]);
  const multiRecipientFanout = fanoutJobs.length === 4
    && new Set(fanoutJobs.map((job) => job.id)).size === 4
    && fanoutJobs.filter((job) => job.recipientId === recipient.id).length === 2
    && fanoutJobs.filter((job) => job.recipientId === secondRecipient.id).length === 2;
  fanoutJobs[0].progress = 50;
  const multiRecipientIndependentJobs = fanoutJobs.slice(1).every((job) => job.progress === 0)
    && fanoutJobs.every((job) => job.transferId === null)
    && fanoutJobs.every((job) => fanoutSources.some((source) => source.id === job.sourceId));
  state.recipients = [recipient, secondRecipient];
  state.selectedRecipientIds = new Set();
  selectRecipient(recipient.id);
  selectRecipient(secondRecipient.id);
  selectRecipient(recipient.id);
  const multiRecipientToggle = state.selectedRecipientIds.size === 1
    && state.selectedRecipientIds.has(secondRecipient.id)
    && state.recipientSelectionTouched;
  const duplicateToken = await privateContentToken(file);
  const matchingToken = await privateContentToken(new File([original], "Renamed.txt", { type: "text/plain" }));
  const changedToken = await privateContentToken(new File([original + " changed"], "Confidential_Budget_2026.txt", { type: "text/plain" }));
  if (duplicateToken !== matchingToken || duplicateToken === changedToken) {
    throw new Error("Browser-keyed duplicate detection is not content-stable");
  }
  state.lifecycle.encryptFilename = true;
  const plan = await createEncryptionPlan(file, recipient);
  if (JSON.stringify(plan.encryption).includes(file.name)) throw new Error("Filename leaked into the server envelope");

  const plaintext = await file.arrayBuffer();
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: chunkIv(plan.ivPrefix, 0),
      additionalData: encryptedChunkAad(plan.context, 0, plan.chunkCount),
      tagLength: 128,
    },
    plan.fileKey,
    plaintext,
  );

  state.currentDevice = {
    id: recipient.id,
    name: recipient.name,
    encryption_key_id: recipient.encryption_key_id,
    encryption_ready: true,
  };
  state.encryptionIdentity = {
    privateKey: recipientPair.privateKey,
    publicKey: recipientPair.publicKey,
    privateJwk: recipientPrivate,
    publicJwk: recipientPublic,
  };
  state.transferSecrets.clear();
  const transfer = {
    id: "33333333-3333-4333-8333-333333333333",
    encrypted: true,
    available: true,
    encryption: plan.encryption,
    ciphertext_size: ciphertext.byteLength,
    filename: "Encrypted file",
    content_type: "application/octet-stream",
    size: file.size,
  };
  const unlocked = await unlockTransfer(transfer);
  if (!unlocked.encryption_unlocked) throw new Error(unlocked.encryption_error || "Recipient could not unwrap the key");
  if (unlocked.filename !== file.name) throw new Error("Encrypted filename did not decrypt");
  const decrypted = await decryptEncryptedResponse(new Response(ciphertext), unlocked);
  if (await decrypted.text() !== original) throw new Error("Decrypted content did not match");

  const tampered = new Uint8Array(ciphertext.slice(0));
  tampered[0] ^= 1;
  let integrityRejected = false;
  try {
    await decryptEncryptedResponse(new Response(tampered), unlocked);
  } catch (error) {
    integrityRejected = error.name === "OperationError";
  }
  if (!integrityRejected) throw new Error("Tampered AES-GCM ciphertext was not rejected");
  const pickerWindow = { isSecureContext: true, showSaveFilePicker() {} };
  const mobilePickerBypassed = !shouldUseDesktopSavePicker(
    { userAgent: "Mozilla/5.0 (Linux; Android 16; Mobile)", userAgentData: { mobile: true } },
    pickerWindow,
    { askDesktopLocation: true },
  );
  const ipadPickerBypassed = !shouldUseDesktopSavePicker(
    { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X)", maxTouchPoints: 5 },
    pickerWindow,
    { askDesktopLocation: true },
  );
  const desktopPickerPreserved = shouldUseDesktopSavePicker(
    { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", userAgentData: { mobile: false } },
    pickerWindow,
    { askDesktopLocation: true },
  );
  const desktopDownloadsPreference = !shouldUseDesktopSavePicker(
    { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", userAgentData: { mobile: false } },
    pickerWindow,
    { askDesktopLocation: false },
  );
  const actionableStorageError = downloadFailureMessage(
    new DOMException("Quota exceeded", "QuotaExceededError"),
  ) === "Insufficient storage available. Please free up some space and try again.";
  let pauseAborted = false;
  let pauseReleased = false;
  const pauseJob = {
    paused: false,
    resumable: true,
    resume: null,
    controller: { abort() { pauseAborted = true; } },
  };
  setDownloadPaused(pauseJob, true);
  const pauseWait = waitForDownloadResume(pauseJob).then(() => { pauseReleased = true; });
  await new Promise((resolve) => setTimeout(resolve, 0));
  if (pauseReleased) throw new Error("Paused download checkpoint released too early");
  setDownloadPaused(pauseJob, false);
  await pauseWait;
  const cooperativeDesktopPause = pauseAborted && pauseReleased && !pauseJob.paused;
  return {
    filenameEncrypted: true,
    recipientUnwrappedKey: true,
    contentRoundTrip: true,
    tamperRejected: true,
    senderKeyPersisted: Boolean(senderIdentity.privateJwk),
    privateDuplicateToken: duplicateToken.length === 43,
    authenticatedResumeChunk: encryptedChunkLength(plan.encryption, 0) === ciphertext.byteLength,
    mobilePickerBypassed,
    ipadPickerBypassed,
    desktopPickerPreserved,
    desktopDownloadsPreference,
    actionableStorageError,
    cooperativeDesktopPause,
    recoveryHidesPrivateKey,
    recoveryRoundTrip,
    wrongRecoveryPasswordRejected,
    wrongDeviceRecoveryRejected,
    multiRecipientFanout,
    multiRecipientIndependentJobs,
    multiRecipientToggle,
  };
})()
`;

vm.runInContext(testSource, context)
  .then((result) => {
    assert.strictEqual(Object.keys(result).length, 20);
    assert.ok(Object.values(result).every(Boolean));
    console.log("frontend cryptography checks passed", JSON.stringify(result));
  })
  .catch((error) => {
    console.error(error.stack || error);
    process.exitCode = 1;
  });
