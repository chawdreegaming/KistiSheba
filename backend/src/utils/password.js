
"use strict";

const bcrypt = require("bcryptjs");

const DEFAULT_ROUNDS = 12;

function getRounds() {
  const configuredRounds = Number(process.env.BCRYPT_ROUNDS);

  if (
    Number.isInteger(configuredRounds) &&
    configuredRounds >= 10 &&
    configuredRounds <= 14
  ) {
    return configuredRounds;
  }

  return DEFAULT_ROUNDS;
}

async function hashPassword(password) {
  if (typeof password !== "string" || password.length < 8) {
    throw new Error("Password must contain at least 8 characters");
  }

  if (password.length > 72) {
    throw new Error("Password is too long");
  }

  const saltRounds = getRounds();

  return bcrypt.hash(password, saltRounds);
}

async function verifyPassword(password, passwordHash) {
  if (
    typeof password !== "string" ||
    typeof passwordHash !== "string"
  ) {
    return false;
  }

  if (password.length > 72) {
    return false;
  }

  return bcrypt.compare(password, passwordHash);
}

module.exports = {
  hashPassword,
  verifyPassword
};
