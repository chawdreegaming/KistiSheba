
"use strict";

const RESEND_API_URL = "https://api.resend.com/emails";
const EMAIL_TIMEOUT_MS = 10000;

function getEmailConfig() {
  const apiKey = String(process.env.RESEND_API_KEY || "").trim();
  const from = String(process.env.EMAIL_FROM || "").trim();
  const fromName = String(
    process.env.EMAIL_FROM_NAME || "KistiSheba"
  ).trim();

  if (!apiKey) {
    throw new Error("RESEND_API_KEY is not configured.");
  }

  if (!from || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(from)) {
    throw new Error("A valid EMAIL_FROM address is required.");
  }

  return {
    apiKey,
    from: `${fromName} <${from}>`
  };
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

async function sendEmail({ to, subject, html, text }) {
  if (
    typeof to !== "string" ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to.trim())
  ) {
    throw new Error("A valid recipient email address is required.");
  }

  if (
    typeof subject !== "string" ||
    !subject.trim() ||
    typeof html !== "string" ||
    !html.trim()
  ) {
    throw new Error("Email subject and HTML content are required.");
  }

  const config = getEmailConfig();

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    EMAIL_TIMEOUT_MS
  );

  try {
    const response = await fetch(RESEND_API_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.apiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: config.from,
        to: [to.trim()],
        subject: subject.trim(),
        html,
        ...(typeof text === "string" ? { text } : {})
      }),
      signal: controller.signal
    });

    const result = await response.json().catch(() => ({}));

    if (!response.ok) {
      const error = new Error(
        "Email provider rejected the request."
      );
      error.statusCode = 502;
      error.providerStatus = response.status;
      throw error;
    }

    if (!result.id) {
      throw new Error("Email provider returned no message ID.");
    }

    return {
      success: true,
      messageId: result.id
    };
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("Email delivery request timed out.");
    }

    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

async function sendActivationOtp({
  to,
  code,
  purpose,
  expiresInMinutes = 10
}) {
  if (
    typeof code !== "string" ||
    !/^\d{6}$/.test(code)
  ) {
    throw new Error("A valid six-digit OTP is required.");
  }

  const allowedPurposes = {
    initial_activation: "Account Activation",
    password_reset: "Password Reset"
  };

  const purposeTitle = allowedPurposes[purpose];

  if (!purposeTitle) {
    throw new Error("Invalid email OTP purpose.");
  }

  const safeCode = escapeHtml(code);
  const safePurpose = escapeHtml(purposeTitle);
  const safeExpiry = escapeHtml(expiresInMinutes);

  const html = `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width">
      <title>KistiSheba Verification Code</title>
    </head>
    <body style="
      margin:0;
      padding:24px;
      background:#f3f5fa;
      font-family:Arial,sans-serif;
      color:#17233b;
    ">
      <div style="
        max-width:480px;
        margin:20px auto;
        padding:30px;
        background:#ffffff;
        border-radius:14px;
      ">
        <h2 style="color:#102b50;margin-top:0">
          KistiSheba
        </h2>

        <p>Your ${safePurpose} verification code is:</p>

        <div style="
          margin:25px 0;
          padding:18px;
          text-align:center;
          background:#eef3ff;
          border-radius:10px;
          color:#102b50;
          font-size:32px;
          font-weight:bold;
          letter-spacing:8px;
        ">
          ${safeCode}
        </div>

        <p>
          This code expires in
          <strong>${safeExpiry} minutes</strong>.
        </p>

        <p>
          Never share this code with anyone.
          KistiSheba staff will never ask you for it.
        </p>

        <hr style="border:0;border-top:1px solid #e5e9f0">

        <p style="font-size:12px;color:#788398">
          If you did not request this code, you can ignore
          this email.
        </p>
      </div>
    </body>
    </html>
  `;

  const text = [
    "KistiSheba",
    `${purposeTitle} verification code: ${code}`,
    `This code expires in ${expiresInMinutes} minutes.`,
    "Never share this code with anyone."
  ].join("\n");

  return sendEmail({
    to,
    subject: `KistiSheba - ${purposeTitle} OTP`,
    html,
    text
  });
}

module.exports = {
  sendEmail,
  sendActivationOtp
};
