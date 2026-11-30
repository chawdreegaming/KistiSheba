
"use strict";

const crypto = require("crypto");

const ID_PREFIXES = Object.freeze({
  showroom: "KS-SH",
  staff: "KS-ST",
  customer: "KS-CU",
  superAdmin: "KS-SA"
});

function generateUserId(type) {
  const prefix = ID_PREFIXES[type];

  if (!prefix) {
    throw new Error("Invalid User ID type.");
  }

  // Generate a cryptographically random, URL-safe identifier.
  const randomPart = crypto
    .randomBytes(8)
    .toString("hex")
    .toUpperCase();

  return `${prefix}-${randomPart}`;
}

function generateShowroomId() {
  return generateUserId("showroom");
}

function generateStaffId() {
  return generateUserId("staff");
}

function generateCustomerId() {
  return generateUserId("customer");
}

function generateSuperAdminId() {
  return generateUserId("superAdmin");
}

module.exports = {
  generateUserId,
  generateShowroomId,
  generateStaffId,
  generateCustomerId,
  generateSuperAdminId
};
