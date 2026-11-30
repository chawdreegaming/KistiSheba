
"use strict";

// Normalize Bangladeshi mobile numbers.
function normalizeBangladeshPhone(phone) {
  if (typeof phone !== "string") {
    return null;
  }

  let value = phone.trim().replace(/[\s()-]/g, "");

  if (value.startsWith("+880")) {
    value = value.slice(1);
  }

  if (value.startsWith("8801") && value.length === 13) {
    value = "0" + value.slice(3);
  }

  if (!/^01[3-9]\d{8}$/.test(value)) {
    return null;
  }

  return "+88" + value;
}

// Validate Bangladeshi mobile numbers.
function isValidBangladeshPhone(phone) {
  return normalizeBangladeshPhone(phone) !== null;
}

// Normalize email addresses.
function normalizeEmail(email) {
  if (typeof email !== "string") {
    return null;
  }

  const value = email.trim().toLowerCase();

  if (value.length > 255) {
    return null;
  }

  const emailPattern =
    /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

  return emailPattern.test(value) ? value : null;
}

// Validate password length.
function isValidPassword(password) {
  return (
    typeof password === "string" &&
    password.length >= 8 &&
    password.length <= 72
  );
}

// Create a URL-friendly showroom slug.
function createSlug(value) {
  if (typeof value !== "string") {
    return "";
  }

  return value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 100);
}

// Validate showroom slug.
function isValidSlug(slug) {
  return (
    typeof slug === "string" &&
    /^[a-z0-9-]{3,100}$/.test(slug)
  );
}

// Validate required text.
function isValidText(value, min = 2, max = 180) {
  return (
    typeof value === "string" &&
    value.trim().length >= min &&
    value.trim().length <= max
  );
}

module.exports = {
  normalizeBangladeshPhone,
  isValidBangladeshPhone,
  normalizeEmail,
  isValidPassword,
  createSlug,
  isValidSlug,
  isValidText
};
