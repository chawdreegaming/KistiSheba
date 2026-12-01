
"use strict";

const jwt = require("jsonwebtoken");
const { securityConfig } = require("../config/security");

function getJwtSecret() {
  const secret = securityConfig.jwt.secret;

  if (
    typeof secret !== "string" ||
    secret.length < 32
  ) {
    throw new Error(
      "JWT_SECRET must contain at least 32 characters."
    );
  }

  return secret;
}

function generateToken(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error(
      "A valid token payload is required."
    );
  }

  if (
    typeof payload.userId !== "string" ||
    !payload.userId.trim()
  ) {
    throw new Error(
      "User ID is required for token generation."
    );
  }

  if (
    typeof payload.role !== "string" ||
    !payload.role.trim()
  ) {
    throw new Error(
      "User role is required for token generation."
    );
  }

  const authVersion = Number(payload.authVersion);

  if (
    !Number.isInteger(authVersion) ||
    authVersion < 1
  ) {
    throw new Error(
      "A valid authentication version is required."
    );
  }

  const tenantId =
    payload.tenantId == null
      ? null
      : String(payload.tenantId);

  const membershipId =
    payload.membershipId == null
      ? null
      : String(payload.membershipId);

  return jwt.sign(
    {
      userId: payload.userId,
      role: payload.role,
      tenantId,
      membershipId,
      authVersion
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
  if (
    typeof token !== "string" ||
    !token.trim()
  ) {
    throw new Error(
      "Authentication token is required."
    );
  }

  const decoded = jwt.verify(
    token,
    getJwtSecret(),
    {
      algorithms: ["HS256"],
      issuer: securityConfig.jwt.issuer,
      audience: securityConfig.jwt.audience
    }
  );

  if (
    !decoded ||
    typeof decoded.userId !== "string" ||
    typeof decoded.role !== "string" ||
    !Number.isInteger(decoded.authVersion) ||
    decoded.authVersion < 1
  ) {
    throw new Error(
      "Invalid authentication token payload."
    );
  }

  return decoded;
}

module.exports = {
  generateToken,
  verifyToken
};
