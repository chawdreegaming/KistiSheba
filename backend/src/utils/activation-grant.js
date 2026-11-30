
"use strict";

const crypto = require("crypto");

const GRANT_EXPIRY_MINUTES = 10;

const ALLOWED_PURPOSES = new Set([
  "initial_activation",
  "password_reset"
]);

/**
 * Generate a cryptographically secure activation grant.
 * The raw grant is returned only once.
 */
function generateActivationGrant() {
  return crypto.randomBytes(32).toString("base64url");
}

/**
 * Hash the grant before storing it in PostgreSQL.
 */
function hashActivationGrant(grant) {
  if (
    typeof grant !== "string" ||
    grant.length < 40 ||
    grant.length > 100
  ) {
    throw new Error("Invalid activation grant.");
  }

  return crypto
    .createHash("sha256")
    .update(grant, "utf8")
    .digest("hex");
}

/**
 * Verify a raw grant against its stored SHA-256 hash.
 */
function verifyActivationGrant(grant, storedHash) {
  if (
    typeof storedHash !== "string" ||
    !/^[a-f0-9]{64}$/i.test(storedHash)
  ) {
    return false;
  }

  try {
    const calculatedHash = hashActivationGrant(grant);

    const calculated = Buffer.from(calculatedHash, "hex");
    const stored = Buffer.from(storedHash, "hex");

    if (calculated.length !== stored.length) {
      return false;
    }

    return crypto.timingSafeEqual(calculated, stored);

  } catch (_) {
    return false;
  }
}

/**
 * Validate activation purpose.
 */
function validateActivationPurpose(purpose) {
  if (
    typeof purpose !== "string" ||
    !ALLOWED_PURPOSES.has(purpose)
  ) {
    throw new Error("Invalid activation purpose.");
  }

  return true;
}

module.exports = {
  GRANT_EXPIRY_MINUTES,
  generateActivationGrant,
  hashActivationGrant,
  verifyActivationGrant,
  validateActivationPurpose
};
