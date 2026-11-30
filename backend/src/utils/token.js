
"use strict";

const jwt = require("jsonwebtoken");
const { securityConfig } = require("../config/security");

function getJwtSecret() {
  const secret = securityConfig.jwt.secret;

  if (typeof secret !== "string" || secret.length < 32) {
    throw new Error(
      "JWT_SECRET must contain at least 32 characters."
    );
  }

  return secret;
}

function generateToken(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("A valid token payload is required.");
  }

  if (
    typeof payload.userId !== "string" ||
    !payload.userId.trim()
  ) {
    throw new Error("User ID is required for token generation.");
  }

  if (
    typeof payload.role !== "string" ||
    !payload.role.trim()
  ) {
    throw new Error("User role is required for token generation.");
  }

  return jwt.sign(
    {
      userId: payload.userId,
      role: payload.role,
      tenantId: payload.tenantId || null,
      membershipId: payload.membershipId || null
    },
    getJwtSecret(),
    {
      algorithm: "HS256",
      expiresIn: securityConfig.jwt.expiresIn,
      issuer: securityConfig.jwt.issuer,
      audience: securityConfig.jwt.audience
    }
  );
}

function verifyToken(token) {
  if (typeof token !== "string" || !token.trim()) {
    throw new Error("Authentication token is required.");
  }

  return jwt.verify(token, getJwtSecret(), {
    algorithms: ["HS256"],
    issuer: securityConfig.jwt.issuer,
    audience: securityConfig.jwt.audience
  });
}

module.exports = {
  generateToken,
  verifyToken
};
