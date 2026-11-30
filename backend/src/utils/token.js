
"use strict";

const jwt = require("jsonwebtoken");

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;

  if (!secret || secret.length < 32) {
    throw new Error(
      "JWT_SECRET must be configured and contain at least 32 characters"
    );
  }

  return secret;
}

function generateToken(payload) {
  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new Error("A valid token payload is required");
  }

  return jwt.sign(payload, getJwtSecret(), {
    expiresIn: process.env.JWT_EXPIRES_IN || "1d",
    issuer: "kistisheba",
    audience: "kistisheba-api",
    algorithm: "HS256"
  });
}

function verifyToken(token) {
  if (typeof token !== "string" || !token.trim()) {
    throw new Error("A valid token is required");
  }

  return jwt.verify(token, getJwtSecret(), {
    issuer: "kistisheba",
    audience: "kistisheba-api",
    algorithms: ["HS256"]
  });
}

module.exports = {
  generateToken,
  verifyToken
};
