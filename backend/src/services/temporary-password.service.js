
"use strict";

const {
  verifyPassword
} = require("../utils/password");

/**
 * Verify and consume a Super Admin-issued temporary password.
 *
 * IMPORTANT:
 * Call this function inside an existing PostgreSQL transaction.
 *
 * A successful verification:
 * 1. Locks the temporary password record.
 * 2. Checks its expiry.
 * 3. Verifies the bcrypt hash.
 * 4. Confirms the account is active.
 * 5. Marks the temporary password as used.
 * 6. Saves its hash as the current password.
 * 7. Forces the user to change the password.
 *
 * Only a temporary password created through the
 * Super Admin approval process should be accepted.
 */

async function verifyAndConsumeTemporaryPassword({
  client,
  userId,
  showroomId,
  temporaryPassword
}) {
  if (!client || typeof client.query !== "function") {
    throw new Error(
      "A valid database transaction client is required."
    );
  }

  if (
    !userId ||
    !showroomId ||
    typeof temporaryPassword !== "string" ||
    temporaryPassword.length === 0
  ) {
    return {
      success: false,
      reason: "INVALID_INPUT"
    };
  }

  if (
    Buffer.byteLength(temporaryPassword, "utf8") > 72
  ) {
    return {
      success: false,
      reason: "INVALID_PASSWORD"
    };
  }

  // Find and lock the active temporary password.
  const resetResult = await client.query(
    `
    SELECT
      id,
      user_id,
      showroom_id,
      temporary_password_hash,
      purpose,
      status,
      expires_at

    FROM public.temporary_password_resets

    WHERE user_id = $1
      AND showroom_id = $2
      AND status = 'active'

    ORDER BY created_at DESC

    LIMIT 1

    FOR UPDATE
    `,
    [
      userId,
      showroomId
    ]
  );

  if (resetResult.rowCount !== 1) {
    return {
      success: false,
      reason: "TEMPORARY_PASSWORD_NOT_FOUND"
    };
  }

  const reset = resetResult.rows[0];

  // Check expiry.
  if (
    !reset.expires_at ||
    new Date(reset.expires_at).getTime() <= Date.now()
  ) {
    const expiredResult = await client.query(
      `
      UPDATE public.temporary_password_resets

      SET status = 'expired'

      WHERE id = $1
        AND user_id = $2
        AND showroom_id = $3
        AND status = 'active'

      RETURNING id
      `,
      [
        reset.id,
        userId,
        showroomId
      ]
    );

    if (expiredResult.rowCount !== 1) {
      return {
        success: false,
        reason: "TEMPORARY_PASSWORD_ALREADY_USED"
      };
    }

    return {
      success: false,
      reason: "TEMPORARY_PASSWORD_EXPIRED"
    };
  }

  // Verify the supplied temporary password.
  const passwordMatches = await verifyPassword(
    temporaryPassword,
    reset.temporary_password_hash
  );

  if (!passwordMatches) {
    return {
      success: false,
      reason: "INVALID_PASSWORD"
    };
  }

  // Lock and validate the target account.
  const userResult = await client.query(
    `
    SELECT
      id,
      account_type,
      showroom_id,
      status

    FROM public.users

    WHERE id = $1
      AND showroom_id = $2

    FOR UPDATE
    `,
    [
      userId,
      showroomId
    ]
  );

  if (userResult.rowCount !== 1) {
    return {
      success: false,
      reason: "ACCOUNT_NOT_FOUND"
    };
  }

  const user = userResult.rows[0];

  if (user.status !== "active") {
    return {
      success: false,
      reason: "ACCOUNT_INACTIVE"
    };
  }

  if (
    !["owner", "staff", "customer"].includes(
      user.account_type
    )
  ) {
    return {
      success: false,
      reason: "INVALID_ACCOUNT_TYPE"
    };
  }

  // Consume the temporary password exactly once.
  const consumeResult = await client.query(
    `
    UPDATE public.temporary_password_resets

    SET
      status = 'used',
      used_at = NOW()

    WHERE id = $1
      AND user_id = $2
      AND showroom_id = $3
      AND status = 'active'
      AND expires_at > NOW()

    RETURNING id
    `,
    [
      reset.id,
      userId,
      showroomId
    ]
  );

  if (consumeResult.rowCount !== 1) {
    return {
      success: false,
      reason: "TEMPORARY_PASSWORD_ALREADY_USED"
    };
  }

  // Save the verified temporary password hash.
  // The user must change it immediately after login.
  const updateUserResult = await client.query(
    `
    UPDATE public.users

    SET
      password_hash = $1,
      must_change_password = TRUE,
      auth_version = auth_version + 1,
      updated_at = NOW()

    WHERE id = $2
      AND showroom_id = $3
      AND status = 'active'

    RETURNING id, showroom_id
    `,
    [
      reset.temporary_password_hash,
      userId,
      showroomId
    ]
  );

  if (updateUserResult.rowCount !== 1) {
    throw new Error(
      "Unable to update the account after temporary password verification."
    );
  }

  return {
    success: true,
    userId: updateUserResult.rows[0].id,
    showroomId: updateUserResult.rows[0].showroom_id,
    purpose: reset.purpose,
    mustChangePassword: true
  };
}

module.exports = {
  verifyAndConsumeTemporaryPassword
};
