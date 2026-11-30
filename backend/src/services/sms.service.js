
"use strict";

/*
 * SMS Provider Adapter
 *
 * The real provider integration will be added after
 * the provider credentials and API documentation
 * are available.
 *
 * Never report an SMS as sent unless the provider
 * confirms successful delivery acceptance.
 */

async function sendSms({ phone, message }) {
  if (
    typeof phone !== "string" ||
    !phone.trim() ||
    typeof message !== "string" ||
    !message.trim()
  ) {
    throw new Error("Valid SMS phone and message are required.");
  }

  const provider = String(
    process.env.SMS_PROVIDER || ""
  ).trim().toLowerCase();

  if (!provider) {
    throw new Error("SMS provider is not configured.");
  }

  if (provider === "brilliant") {
    throw new Error(
      "Brilliant SMS integration is not implemented yet."
    );
  }

  throw new Error("Unsupported SMS provider.");
}

module.exports = {
  sendSms
};
