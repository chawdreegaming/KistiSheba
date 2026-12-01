
"use strict";

const crypto = require("crypto");

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const KEY_LENGTH = 32;
const ENCRYPTION_VERSION = "v1";

/**
 * Read and validate the NID encryption key.
 *
 * NID_ENCRYPTION_KEY must contain exactly
 * 64 hexadecimal characters (32 bytes).
 */
function getEncryptionKey() {
  const rawKey = process.env.NID_ENCRYPTION_KEY;

  if (typeof rawKey !== "string" || !/^[a-fA-F0-9]{64}$/.test(rawKey)) {
    throw new Error(
      "NID_ENCRYPTION_KEY must be exactly 64 hexadecimal characters."
    );
  }

  const key = Buffer.from(rawKey, "hex");

  if (key.length !== KEY_LENGTH) {
    throw new Error("Invalid NID encryption key length.");
  }

  return key;
}

/**
 * Normalize a Bangladesh NID number.
 * Spaces and hyphens are removed.
 */
function normalizeNid(nid) {
  if (typeof nid !== "string") {
    throw new Error("NID must be provided as a string.");
  }

  const normalized = nid.replace(/[\s-]/g, "");

  if (!/^\d{10,17}$/.test(normalized)) {
    throw new Error("NID must contain 10 to 17 digits.");
  }

  return normalized;
}

/**
 * Encrypt NID using AES-256-GCM.
 *
 * Stored format:
 * v1:IV:AUTH_TAG:CIPHERTEXT
 */
function encryptNid(nid) {
  const normalized = normalizeNid(nid);
  const key = getEncryptionKey();

  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(
    ALGORITHM,
    key,
    iv,
    { authTagLength: AUTH_TAG_LENGTH }
  );

  const encrypted = Buffer.concat([
    cipher.update(normalized, "utf8"),
    cipher.final()
  ]);

  const authTag = cipher.getAuthTag();

  return [
    ENCRYPTION_VERSION,
    iv.toString("base64url"),
    authTag.toString("base64url"),
    encrypted.toString("base64url")
  ].join(":");
}

/**
 * Decrypt an encrypted NID.
 *
 * Never log the returned plaintext.
 */
function decryptNid(encryptedValue) {
  if (typeof encryptedValue !== "string" || !encryptedValue.trim()) {
    throw new Error("Encrypted NID is required.");
  }

  const parts = encryptedValue.split(":");

  if (parts.length !== 4 || parts[0] !== ENCRYPTION_VERSION) {
    throw new Error("Unsupported or invalid encrypted NID format.");
  }

  const [, ivEncoded, tagEncoded, dataEncoded] = parts;

  let iv;
  let authTag;
  let encrypted;

  try {
    iv = Buffer.from(ivEncoded, "base64url");
    authTag = Buffer.from(tagEncoded, "base64url");
    encrypted = Buffer.from(dataEncoded, "base64url");
  } catch {
    throw new Error("Invalid encrypted NID data.");
  }

  if (
    iv.length !== IV_LENGTH ||
    authTag.length !== AUTH_TAG_LENGTH ||
    encrypted.length === 0
  ) {
    throw new Error("Invalid encrypted NID data.");
  }

  const key = getEncryptionKey();

  try {
    const decipher = crypto.createDecipheriv(
      ALGORITHM,
      key,
      iv,
      { authTagLength: AUTH_TAG_LENGTH }
    );

    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);

    return normalizeNid(decrypted.toString("utf8"));
  } catch {
    throw new Error("NID decryption failed.");
  }
}

/**
 * Return only the last four digits.
 */
function maskNid(nid) {
  const normalized = normalizeNid(nid);

  return "*".repeat(normalized.length - 4) +
    normalized.slice(-4);
}

module.exports = {
  encryptNid,
  decryptNid,
  maskNid,
  normalizeNid
};
