
"use strict";

const {
  query
} = require("../config/database");

/**
 * Submit a Forgot Password request.
 *
 * User ID and registered phone number must match.
 *
 * The database function performs the actual verification
 * and creates the request securely.
 *
 * This service intentionally returns the same response
 * for invalid details and an existing pending request
 * to avoid exposing account information.
 */

async function submitPasswordResetRequest({
  userId,
  phone,
  ipAddress = null
}) {
  if (
    typeof userId !== "string" ||
    typeof phone !== "string"
  ) {
    return {
      success: false,
      reason: "INVALID_INPUT"
    };
  }

  const normalizedUserId = userId.trim();
  const normalizedPhone = phone.trim();

  if (
    !normalizedUserId ||
    !normalizedPhone ||
    normalizedUserId.length > 60 ||
    normalizedPhone.length > 25
  ) {
    return {
      success: false,
      reason: "INVALID_INPUT"
    };
  }

  // Accept only a valid IP address or NULL.
  // PostgreSQL will validate the INET parameter.
  const safeIpAddress =
    typeof ipAddress === "string" &&
    ipAddress.length <= 45
      ? ipAddress
      : null;

  const result = await query(
    `
    SELECT public.create_password_reset_request(
      $1::TEXT,
      $2::TEXT,
      $3::INET
    ) AS accepted
    `,
    [
      normalizedUserId,
      normalizedPhone,
      safeIpAddress
    ]
  );

  if (
    result.rowCount !== 1 ||
    result.rows[0].accepted !== true
  ) {
    return {
      success: false,
      reason: "DETAILS_NOT_MATCHED"
    };
  }

  return {
    success: true,
    message:
      "If the submitted details are valid, your password reset request has been submitted for Super Admin review."
  };
}

module.exports = {
  submitPasswordResetRequest
};
