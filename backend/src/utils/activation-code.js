
"use strict";

const crypto = require("crypto");

const OTP_LENGTH = 6;
const OTP_EXPIRY_MINUTES = 10;
const MAX_OTP_ATTEMPTS = 5;

function getOtpSecret() {
  const secret = process.env.OTP_HASH_SECRET;

  if (
    typeof secret !== "string" ||
    Buffer.byteLength(secret, "utf8") < 32
  ) {
    throw new Error(
      "OTP_HASH_SECRET must contain at least 32 bytes."
    );
  }

  return secret;
}

/**
 * Generate a cryptographically secure 6-digit OTP.
 */
function generateActivationCode() {
  return crypto
    .randomInt(100000, 1000000)
    .toString()
    .padStart(OTP_LENGTH, "0");
}

/**
 * Create an HMAC-SHA256 hash.
 * The secret protects short OTP codes against offline
 * brute-force attempts if the database is exposed.
 */
function hashActivationCode(userId, code, purpose) {
  if (
    typeof userId !== "string" ||
    !userId.trim() ||
    typeof code !== "string" ||
    !/^\d{6}$/.test(code) ||
    typeof purpose !== "string" ||
    !purpose.trim()
  ) {
    throw new Error("Invalid activation code information.");
  }

  const payload = [
    userId.trim(),
    purpose.trim(),
    code
  ].join("|");

  return crypto
    .createHmac("sha256", getOtpSecret())
    .update(payload, "utf8")
    .digest("hex");
}

/**
 * Compare OTP hashes without ordinary string comparison.
 */
function verifyActivationCode(
  userId,
  code,
  purpose,
  storedHash
) {
  if (
    typeof storedHash !== "string" ||
    !/^[a-f0-9]{64}$/i.test(storedHash)
  ) {
    return false;
  }

  try {
    const expectedHash = hashActivationCode(
      userId,
      code,
      purpose
    );

    const expected = Buffer.from(expectedHash, "hex");
    const received = Buffer.from(storedHash, "hex");

    if (expected.length !== received.length) {
      return false;
    }

    return crypto.timingSafeEqual(expected, received);

  } catch (_) {
    return false;
  }
}

module.exports = {
  OTP_LENGTH,
  OTP_EXPIRY_MINUTES,
  MAX_OTP_ATTEMPTS,
  generateActivationCode,
  hashActivationCode,
  verifyActivationCode
};
