
"use strict";

function getNumber(value, fallback, min, max) {
  const number = Number(value);

  if (!Number.isInteger(number)) {
    return fallback;
  }

  return Math.min(Math.max(number, min), max);
}

const securityConfig = {
  password: {
    bcryptRounds: getNumber(
      process.env.BCRYPT_ROUNDS,
      12,
      10,
      14
    ),
    minLength: 8,
    maxLength: 72
  },

  jwt: {
    secret: process.env.JWT_SECRET || "",
    expiresIn: process.env.JWT_EXPIRES_IN || "1d",
    issuer: process.env.JWT_ISSUER || "kistisheba",
    audience: process.env.JWT_AUDIENCE || "kistisheba-api",
    algorithm: "HS256"
  },

  login: {
    maxAttempts: getNumber(
      process.env.LOGIN_MAX_ATTEMPTS,
      5,
      3,
      10
    ),
    lockMinutes: getNumber(
      process.env.LOGIN_LOCK_MINUTES,
      15,
      5,
      60
    )
  },

  session: {
    tokenType: "Bearer"
  }
};

function validateJwtSecret() {
  if (securityConfig.jwt.secret.length < 32) {
    throw new Error(
      "JWT_SECRET must contain at least 32 characters."
    );
  }

  return true;
}

function validateSecurityConfig() {
  validateJwtSecret();

  return true;
}

module.exports = {
  securityConfig,
  validateJwtSecret,
  validateSecurityConfig
};
