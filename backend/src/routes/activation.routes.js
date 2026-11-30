
"use strict";

const express = require("express");
const { getClient } = require("../config/database");

const {
  hashPassword,
  validatePassword
} = require("../utils/password");

const {
  OTP_LENGTH,
  MAX_OTP_ATTEMPTS,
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

const router = express.Router();

const ALLOWED_PURPOSES = new Set([
  "initial_activation",
  "password_reset"
]);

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

function isUuid(value) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}


/*
=====================================================
POST /api/auth/activation/request

OTP delivery is disabled until an SMS provider
has been configured and verified.
=====================================================
*/

router.post("/request", async (req, res) => {
  return res.status(503).json({
    success: false,
    code: "SMS_PROVIDER_NOT_CONFIGURED",
    message:
      "Account activation is temporarily unavailable. Please try again later."
  });
});


/*
=====================================================
POST /api/auth/activation/verify

Verify OTP and create a short-lived activation grant.

Body:
{
  "userId": "KS-OWN-XXXXXXXXXXXX",
  "code": "123456",
  "purpose": "initial_activation"
}
=====================================================
*/

router.post("/verify", async (req, res) => {
  const userCode = cleanString(req.body.userId, 60);
  const code = cleanString(req.body.code, OTP_LENGTH);
  const purpose = cleanString(req.body.purpose, 30);

  if (!userCode || !code || !purpose) {
    return sendError(
      res,
      400,
      "User ID, OTP and purpose are required."
    );
  }

  if (!/^\d{6}$/.test(code)) {
    return sendError(
      res,
      400,
      "OTP must contain exactly 6 digits."
    );
  }

  if (!ALLOWED_PURPOSES.has(purpose)) {
    return sendError(
      res,
      400,
      "Invalid activation purpose."
    );
  }

  const client = await getClient();

  try {
    await client.query("BEGIN");

    const userResult = await client.query(
      `
      SELECT
        id,
        user_code,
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

      return sendError(
        res,
        400,
        "Invalid activation information."
      );
    }

    const user = userResult.rows[0];

    if (user.status !== "active") {
      await client.query("ROLLBACK");

      return sendError(
        res,
        403,
        "This account is not active."
      );
    }

    if (purpose === "initial_activation") {
      if (
        user.password_hash !== null ||
        user.must_change_password !== true
      ) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "This account does not require initial activation."
        );
      }
    }

    if (purpose === "password_reset") {
      if (!user.password_hash) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "This account must complete initial activation first."
        );
      }
    }

    const tokenResult = await client.query(
      `
      SELECT
        id,
        token_hash,
        expires_at,
        attempt_count,
        max_attempts

      FROM account_activation_tokens

      WHERE user_id = $1
        AND purpose = $2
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
        "No valid activation code was found. Request a new code."
      );
    }

    const activation = tokenResult.rows[0];

    if (
      activation.attempt_count >=
      Math.min(activation.max_attempts, MAX_OTP_ATTEMPTS)
    ) {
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
        429,
        "Maximum OTP attempts exceeded. Request a new code."
      );
    }

    const valid = verifyActivationCode(
      String(user.id),
      code,
      purpose,
      activation.token_hash
    );

    if (!valid) {
      const newAttemptCount = activation.attempt_count + 1;

      await client.query(
        `
        UPDATE account_activation_tokens
        SET
          attempt_count = $1,
          revoked_at = CASE
            WHEN $1 >= LEAST(max_attempts, $2)
            THEN NOW()
            ELSE revoked_at
          END
        WHERE id = $3
        `,
        [
          newAttemptCount,
          MAX_OTP_ATTEMPTS,
          activation.id
        ]
      );

      await client.query("COMMIT");

      return sendError(
        res,
        400,
        newAttemptCount >= MAX_OTP_ATTEMPTS
          ? "Maximum OTP attempts exceeded. Request a new code."
          : "Incorrect OTP."
      );
    }

    /*
     * Consume the OTP before issuing a grant.
     * Both operations are part of the same transaction.
     */
    await client.query(
      `
      UPDATE account_activation_tokens
      SET used_at = NOW()
      WHERE id = $1
      `,
      [activation.id]
    );

    /*
     * Revoke older unused grants for this purpose.
     */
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
      message: "OTP verified successfully.",
      activationGrant: grant,
      expiresInMinutes: GRANT_EXPIRY_MINUTES
    });

  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_) {
      // Ignore rollback errors.
    }

    console.error("Activation verification error:", error);

    return sendError(
      res,
      500,
      "Unable to verify activation code."
    );

  } finally {
    client.release();
  }
});


/*
=====================================================
POST /api/auth/activation/set-password

Body:
{
  "activationGrant": "...",
  "newPassword": "..."
}
=====================================================
*/

router.post("/set-password", async (req, res) => {
  const grant = cleanString(
    req.body.activationGrant,
    100
  );

  const newPassword =
    typeof req.body.newPassword === "string"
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
      "Invalid activation grant."
    );
  }

  const client = await getClient();

  try {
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
        "Invalid, expired or already used activation grant."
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
        "Invalid activation grant."
      );
    }

    const userResult = await client.query(
      `
      SELECT
        id,
        password_hash,
        must_change_password,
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
        404,
        "Account not found."
      );
    }

    const user = userResult.rows[0];

    if (user.status !== "active") {
      await client.query("ROLLBACK");

      return sendError(
        res,
        403,
        "This account is not active."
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
          409,
          "Initial account activation is no longer available."
        );
      }
    }

    if (activationGrant.purpose === "password_reset") {
      if (!user.password_hash) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "Initial account activation is required."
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

    /*
     * Consume the grant exactly once.
     */
    await client.query(
      `
      UPDATE account_activation_grants
      SET consumed_at = NOW()
      WHERE id = $1
      `,
      [activationGrant.id]
    );

    /*
     * Revoke all remaining unused activation codes
     * and grants for this user and purpose.
     */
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
    try {
      await client.query("ROLLBACK");
    } catch (_) {
      // Ignore rollback errors.
    }

    console.error("Activation password setup error:", error);

    return sendError(
      res,
      500,
      "Unable to set account password."
    );

  } finally {
    client.release();
  }
});

module.exports = router;
