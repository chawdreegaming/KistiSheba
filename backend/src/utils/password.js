
"use strict";

const bcrypt = require("bcryptjs");

const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_LENGTH = 72;

const configuredRounds = Number(process.env.BCRYPT_ROUNDS) || 12;

const SALT_ROUNDS = Math.min(
  Math.max(configuredRounds, 10),
  14
);

function validatePassword(password) {
  if (typeof password !== "string") {
    throw new Error("Password must be a string.");
  }

  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`
    );
  }

  if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_LENGTH) {
    throw new Error(
      `Password must not exceed ${MAX_PASSWORD_LENGTH} bytes.`
    );
  }

  return true;
}

async function hashPassword(password) {
  validatePassword(password);

  return bcrypt.hash(password, SALT_ROUNDS);
}

async function verifyPassword(password, passwordHash) {
  if (
    typeof password !== "string" ||
    typeof passwordHash !== "string" ||
    !passwordHash
  ) {
    return false;
  }

  if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_LENGTH) {
    return false;
  }

  return bcrypt.compare(password, passwordHash);
}

module.exports = {
  validatePassword,
  hashPassword,
  verifyPassword
};
