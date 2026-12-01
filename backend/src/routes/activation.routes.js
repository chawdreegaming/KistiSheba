
"use strict";

const express = require("express");
const rateLimit = require("express-rate-limit");

const { getClient } = require("../config/database");

const {
  hashPassword,
  validatePassword
} = require("../utils/password");

const {
  OTP_LENGTH,
  OTP_EXPIRY_MINUTES,
  MAX_OTP_ATTEMPTS,
  generateActivationCode,
  hashActivationCode,
  verifyActivationCode
} = require("../utils/activation-code");

const {
  GRANT_EXPIRY_MINUTES,
  generateActivationGrant,
  hashActivationGrant,
  verifyActivationGrant,
  validateActivationPurpose
} = require("../utils/activation-grant");

const {
  sendActivationOtp
} = require("../services/email.service");

const router = express.Router();

const ALLOWED_PURPOSES = new Set([
  "initial_activation",
  "password_reset"
]);

const GENERIC_REQUEST_MESSAGE =
  "If the account is eligible, a verification code will be sent to its registered email address.";

const GENERIC_VERIFY_MESSAGE =
  "The verification code is invalid, expired, or unavailable.";

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

function cleanString(value, maxLength = 100) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

function createLimiter(windowMs, limit, message) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
      success: false,
      message
    },
    handler(req, res) {
      return res.status(429).json({
        success: false,
        message
      });
    }
  });
}

const requestLimiter = createLimiter(
  15 * 60 * 1000,
  10,
  "Too many verification requests. Please try again later."
);

const verifyLimiter = createLimiter(
  15 * 60 * 1000,
  20,
  "Too many verification attempts. Please try again later."
);

const passwordLimiter = createLimiter(
  15 * 60 * 1000,
  10,
  "Too many password requests. Please try again later."
);

// ==================================================
// POST /api/activation/request
// Request an email OTP using User ID.
// ==================================================

router.post("/request", requestLimiter, async (req, res) => {
  const userCode = cleanString(req.body?.userId, 60);
  const purpose = cleanString(req.body?.purpose, 30);

  if (
    !userCode ||
    !purpose ||
    !ALLOWED_PURPOSES.has(purpose)
  ) {
    return sendError(
      res,
      400,
      "User ID and a valid verification purpose are required."
    );
  }

  let client;
  let tokenId = null;
  let userEmail = null;
  let otp = null;
  let userId = null;

  try {
    client = await getClient();
    await client.query("BEGIN");

    // Lock the user row to serialize OTP requests.
    const userResult = await client.query(
      `
      SELECT
        id,
        user_code,
        email,
        account_type,
        password_hash,
        must_change_password,
        status

      FROM users

      WHERE user_code = $1

      FOR UPDATE
      `,
      [userCode]
    );

    if (userResult.rowCount !== 1) {
      await client.query("ROLLBACK");

      return res.status(202).json({
        success: true,
        message: GENERIC_REQUEST_MESSAGE
      });
    }

    const user = userResult.rows[0];

    const eligibleAccount =
      user.status === "active" &&
      ["owner", "staff", "customer"].includes(user.account_type) &&
      typeof user.email === "string" &&
      user.email.trim().length > 0;

    const eligiblePurpose =
      purpose === "initial_activation"
        ? user.password_hash === null &&
          user.must_change_password === true
        : Boolean(user.password_hash);

    if (!eligibleAccount || !eligiblePurpose) {
      await client.query("ROLLBACK");

      return res.status(202).json({
        success: true,
        message: GENERIC_REQUEST_MESSAGE
      });
    }

    // Prevent frequent OTP requests for the same account.
    const recentResult = await client.query(
      `
      SELECT
        COUNT(*)::INTEGER AS request_count,
        MAX(created_at) AS last_request_at

      FROM account_activation_tokens

      WHERE user_id = $1
        AND purpose = $2
        AND created_at > NOW() - INTERVAL '24 hours'
      `,
      [user.id, purpose]
    );

    const recentCount = Number(
      recentResult.rows[0]?.request_count || 0
    );

    const lastRequestAt =
      recentResult.rows[0]?.last_request_at;

    if (recentCount >= 5) {
      await client.query("ROLLBACK");

      return res.status(202).json({
        success: true,
        message: GENERIC_REQUEST_MESSAGE
      });
    }

    if (lastRequestAt) {
      const secondsSinceLastRequest =
        (Date.now() - new Date(lastRequestAt).getTime()) / 1000;

      if (secondsSinceLastRequest < 60) {
        await client.query("ROLLBACK");

        return res.status(202).json({
          success: true,
          message: GENERIC_REQUEST_MESSAGE
        });
      }
    }

    // Revoke any previous unused OTP.
    await client.query(
      `
      UPDATE account_activation_tokens

      SET revoked_at = NOW()

      WHERE user_id = $1
        AND purpose = $2
        AND used_at IS NULL
        AND revoked_at IS NULL
      `,
      [user.id, purpose]
    );

    otp = generateActivationCode();

    const tokenHash = hashActivationCode(
      String(user.id),
      otp,
      purpose
    );

    const tokenResult = await client.query(
      `
      INSERT INTO account_activation_tokens (
        user_id,
        token_hash,
        purpose,
        delivery_channel,
        expires_at,
        attempt_count,
        max_attempts,
        delivery_status
      )

      VALUES (
        $1,
        $2,
        $3,
        'email',
        NOW() + ($4 * INTERVAL '1 minute'),
        0,
        $5,
        'pending'
      )

      RETURNING id
      `,
      [
        user.id,
        tokenHash,
        purpose,
        OTP_EXPIRY_MINUTES,
        MAX_OTP_ATTEMPTS
      ]
    );

    tokenId = tokenResult.rows[0].id;
    userId = user.id;
    userEmail = user.email.trim();

    await client.query("COMMIT");

  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {
        // Ignore rollback errors.
      }
    }

    console.error(
      "[ACTIVATION REQUEST ERROR]",
      error.message
    );

    return sendError(
      res,
      500,
      "Unable to process the verification request."
    );

  } finally {
    if (client) client.release();
  }

  // Send the email only after the database transaction commits.
  try {
    const delivery = await sendActivationOtp({
      to: userEmail,
      code: otp,
      purpose,
      expiresInMinutes: OTP_EXPIRY_MINUTES
    });

    // Mark the token as sent only after Resend accepts it.
    const updateClient = await getClient();

    try {
      await updateClient.query(
        `
        UPDATE account_activation_tokens

        SET delivery_status = 'sent'

        WHERE id = $1
          AND user_id = $2
          AND used_at IS NULL
          AND revoked_at IS NULL
        `,
        [tokenId, userId]
      );
    } finally {
      updateClient.release();
    }

    // Do not log OTP, email address, or grant.
    console.log(
      "[ACTIVATION EMAIL] Provider accepted message:",
      delivery.messageId
    );

  } catch (error) {
    console.error(
      "[ACTIVATION EMAIL ERROR]",
      error.message
    );

    // Never leave an undelivered OTP usable.
    try {
      const cleanupClient = await getClient();

      try {
        await cleanupClient.query(
          `
          UPDATE account_activation_tokens

          SET
            delivery_status = 'failed',
            revoked_at = NOW()

          WHERE id = $1
            AND used_at IS NULL
            AND revoked_at IS NULL
          `,
          [tokenId]
        );
      } finally {
        cleanupClient.release();
      }
    } catch (cleanupError) {
      console.error(
        "[ACTIVATION CLEANUP ERROR]",
        cleanupError.message
      );
    }
  }

  return res.status(202).json({
    success: true,
    message: GENERIC_REQUEST_MESSAGE
  });
});


// ==================================================
// POST /api/activation/verify
// Verify OTP and create a short-lived grant.
// ==================================================

router.post("/verify", verifyLimiter, async (req, res) => {
  const userCode = cleanString(req.body?.userId, 60);
  const code = cleanString(req.body?.code, OTP_LENGTH);
  const purpose = cleanString(req.body?.purpose, 30);

  if (
    !userCode ||
    !code ||
    !purpose ||
    !ALLOWED_PURPOSES.has(purpose)
  ) {
    return sendError(
      res,
      400,
      "Invalid verification information."
    );
  }

  if (!/^\d{6}$/.test(code)) {
    return sendError(
      res,
      400,
      "The verification code must contain 6 digits."
    );
  }

  let client;

  try {
    client = await getClient();
    await client.query("BEGIN");

    const userResult = await client.query(
      `
      SELECT
        id,
        password_hash,
        must_change_password,
        account_type,
        status

      FROM users

      WHERE user_code = $1

      FOR UPDATE
      `,
      [userCode]
    );

    if (userResult.rowCount !== 1) {
      await client.query("ROLLBACK");

      return sendError(
        res,
        400,
        GENERIC_VERIFY_MESSAGE
      );
    }

    const user = userResult.rows[0];

    const eligibleAccount =
      user.status === "active" &&
      ["owner", "staff", "customer"].includes(user.account_type);

    const eligiblePurpose =
      purpose === "initial_activation"
        ? user.password_hash === null &&
          user.must_change_password === true
        : Boolean(user.password_hash);

    if (!eligibleAccount || !eligiblePurpose) {
      await client.query("ROLLBACK");

      return sendError(
        res,
        400,
        GENERIC_VERIFY_MESSAGE
      );
    }

    const tokenResult = await client.query(
      `
      SELECT
        id,
        token_hash,
        expires_at,
        attempt_count,
        max_attempts,
        delivery_status

      FROM account_activation_tokens

      WHERE user_id = $1
        AND purpose = $2
        AND delivery_channel = 'email'
        AND delivery_status = 'sent'
        AND used_at IS NULL
        AND revoked_at IS NULL
        AND expires_at > NOW()

      ORDER BY created_at DESC

      LIMIT 1

      FOR UPDATE
      `,
      [user.id, purpose]
    );

    if (tokenResult.rowCount !== 1) {
      await client.query("ROLLBACK");

      return sendError(
        res,
        400,
        GENERIC_VERIFY_MESSAGE
      );
    }

    const activation = tokenResult.rows[0];

    const attemptLimit = Math.min(
      Number(activation.max_attempts),
      MAX_OTP_ATTEMPTS
    );

    if (Number(activation.attempt_count) >= attemptLimit) {
      await client.query(
        `
        UPDATE account_activation_tokens

        SET revoked_at = NOW()

        WHERE id = $1
        `,
        [activation.id]
      );

      await client.query("COMMIT");

      return sendError(
        res,
        400,
        GENERIC_VERIFY_MESSAGE
      );
    }

    const valid = verifyActivationCode(
      String(user.id),
      code,
      purpose,
      activation.token_hash
    );

    if (!valid) {
      const nextAttempt =
        Number(activation.attempt_count) + 1;

      await client.query(
        `
        UPDATE account_activation_tokens

        SET
          attempt_count = $1,
          revoked_at = CASE
            WHEN $1 >= $2 THEN NOW()
            ELSE revoked_at
          END

        WHERE id = $3
        `,
        [
          nextAttempt,
          attemptLimit,
          activation.id
        ]
      );

      await client.query("COMMIT");

      return sendError(
        res,
        400,
        GENERIC_VERIFY_MESSAGE
      );
    }

    // Consume the OTP exactly once.
    await client.query(
      `
      UPDATE account_activation_tokens

      SET used_at = NOW()

      WHERE id = $1
      `,
      [activation.id]
    );

    // Revoke previous unused grants.
    await client.query(
      `
      UPDATE account_activation_grants

      SET revoked_at = NOW()

      WHERE user_id = $1
        AND purpose = $2
        AND consumed_at IS NULL
        AND revoked_at IS NULL
      `,
      [user.id, purpose]
    );

    const grant = generateActivationGrant();
    const grantHash = hashActivationGrant(grant);

    await client.query(
      `
      INSERT INTO account_activation_grants (
        user_id,
        grant_hash,
        purpose,
        expires_at
      )

      VALUES (
        $1,
        $2,
        $3,
        NOW() + ($4 * INTERVAL '1 minute')
      )
      `,
      [
        user.id,
        grantHash,
        purpose,
        GRANT_EXPIRY_MINUTES
      ]
    );

    await client.query("COMMIT");

    return res.status(200).json({
      success: true,
      message: "Verification successful.",
      activationGrant: grant,
      expiresInMinutes: GRANT_EXPIRY_MINUTES
    });

  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {
        // Ignore rollback errors.
      }
    }

    console.error(
      "[ACTIVATION VERIFY ERROR]",
      error.message
    );

    return sendError(
      res,
      500,
      "Unable to verify the code."
    );

  } finally {
    if (client) client.release();
  }
});


// ==================================================
// POST /api/activation/set-password
// Set initial password or reset existing password.
// ==================================================

router.post(
  "/set-password",
  passwordLimiter,
  async (req, res) => {
    const grant = cleanString(
      req.body?.activationGrant,
      100
    );

    const newPassword =
      typeof req.body?.newPassword === "string"
        ? req.body.newPassword
        : "";

    if (!grant || !newPassword) {
      return sendError(
        res,
        400,
        "Activation grant and new password are required."
      );
    }

    try {
      validatePassword(newPassword);
    } catch (error) {
      return sendError(
        res,
        400,
        error.message
      );
    }

    let grantHash;

    try {
      grantHash = hashActivationGrant(grant);
    } catch (_) {
      return sendError(
        res,
        400,
        "Invalid or expired activation grant."
      );
    }

    let client;

    try {
      client = await getClient();
      await client.query("BEGIN");

      const grantResult = await client.query(
        `
        SELECT
          id,
          user_id,
          grant_hash,
          purpose,
          expires_at

        FROM account_activation_grants

        WHERE grant_hash = $1
          AND consumed_at IS NULL
          AND revoked_at IS NULL
          AND expires_at > NOW()

        FOR UPDATE
        `,
        [grantHash]
      );

      if (grantResult.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          400,
          "Invalid or expired activation grant."
        );
      }

      const activationGrant = grantResult.rows[0];

      validateActivationPurpose(activationGrant.purpose);

      if (
        !verifyActivationGrant(
          grant,
          activationGrant.grant_hash
        )
      ) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          400,
          "Invalid or expired activation grant."
        );
      }

      const userResult = await client.query(
        `
        SELECT
          id,
          password_hash,
          must_change_password,
          account_type,
          status

        FROM users

        WHERE id = $1

        FOR UPDATE
        `,
        [activationGrant.user_id]
      );

      if (userResult.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          400,
          "Invalid or expired activation grant."
        );
      }

      const user = userResult.rows[0];

      if (
        user.status !== "active" ||
        !["owner", "staff", "customer"].includes(user.account_type)
      ) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          400,
          "Invalid or expired activation grant."
        );
      }

      if (activationGrant.purpose === "initial_activation") {
        if (
          user.password_hash !== null ||
          user.must_change_password !== true
        ) {
          await client.query("ROLLBACK");

          return sendError(
            res,
            400,
            "Invalid or expired activation grant."
          );
        }
      }

      if (activationGrant.purpose === "password_reset") {
        if (!user.password_hash) {
          await client.query("ROLLBACK");

          return sendError(
            res,
            400,
            "Invalid or expired activation grant."
          );
        }
      }

      const passwordHash = await hashPassword(newPassword);

      const updateResult = await client.query(
        `
        UPDATE users

        SET
          password_hash = $1,
          must_change_password = FALSE,
          updated_at = NOW()

        WHERE id = $2
          AND status = 'active'

        RETURNING id
        `,
        [passwordHash, user.id]
      );

      if (updateResult.rowCount !== 1) {
        throw new Error("Password update failed.");
      }

      // Consume this grant exactly once.
      await client.query(
        `
        UPDATE account_activation_grants

        SET consumed_at = NOW()

        WHERE id = $1
        `,
        [activationGrant.id]
      );

      // Revoke remaining unused OTPs.
      await client.query(
        `
        UPDATE account_activation_tokens

        SET revoked_at = NOW()

        WHERE user_id = $1
          AND purpose = $2
          AND used_at IS NULL
          AND revoked_at IS NULL
        `,
        [user.id, activationGrant.purpose]
      );

      // Revoke all other unused grants.
      await client.query(
        `
        UPDATE account_activation_grants

        SET revoked_at = NOW()

        WHERE user_id = $1
          AND purpose = $2
          AND id <> $3
          AND consumed_at IS NULL
          AND revoked_at IS NULL
        `,
        [
          user.id,
          activationGrant.purpose,
          activationGrant.id
        ]
      );

      await client.query("COMMIT");

      return res.status(200).json({
        success: true,
        message: "Password created successfully. You can now log in."
      });

    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (_) {
          // Ignore rollback errors.
        }
      }

      console.error(
        "[ACTIVATION PASSWORD ERROR]",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to set the account password."
      );

    } finally {
      if (client) client.release();
    }
  }
);

module.exports = router;
