
"use strict";

const {
  verifyPassword
} = require("../utils/password");

/**
 * Verify and consume a temporary password.
 *
 * IMPORTANT:
 * Call this function inside an existing PostgreSQL
 * transaction using the correct database connection:
 *
 * - Owner: signed tenant transaction
 * - Super Admin: verified admin transaction
 *
 * A successful verification:
 * 1. Locks the active reset record.
 * 2. Checks the expiry time.
 * 3. Verifies the bcrypt hash.
 * 4. Marks the temporary password as used.
 * 5. Copies its hash to users.password_hash.
 *
 * The copied hash allows the user to change the password
 * using the temporary password as the current password.
 *
 * @param {object} options
 * @param {object} options.client PostgreSQL transaction client
 * @param {string} options.userId Target user UUID
 * @param {string} options.showroomId Target showroom UUID
 * @param {string} options.temporaryPassword Plain temporary password
 *
 * @returns {Promise<object>}
 */
async function verifyAndConsumeTemporaryPassword({
  client,
  userId,
  showroomId,
  temporaryPassword
}) {
  if (
    !client ||
    typeof client.query !== "function"
  ) {
    throw new Error(
      "A valid database transaction client is required."
    );
  }

  if (
    !userId ||
    !showroomId ||
    typeof temporaryPassword !== "string" ||
    !temporaryPassword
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

  // Lock the newest active temporary password.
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

  // Expire the record if its validity period has ended.
  if (
    new Date(reset.expires_at).getTime() <= Date.now()
  ) {
    await client.query(
      `
      UPDATE public.temporary_password_resets

      SET status = 'expired'

      WHERE id = $1
        AND status = 'active'
      `,
      [reset.id]
    );

    return {
      success: false,
      reason: "TEMPORARY_PASSWORD_EXPIRED"
    };
  }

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

  // Ensure the account still exists and is active.
  const userResult = await client.query(
    `
    SELECT
      id,
      status,
      account_type,
      showroom_id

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

  // Mark the temporary password as used.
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

  // Save the verified temporary hash as the current
  // password until the user changes it.
  await client.query(
    `
    UPDATE public.users

    SET
      password_hash = $1,
      must_change_password = TRUE,
      auth_version = COALESCE(auth_version, 1) + 1,
      updated_at = NOW()

    WHERE id = $2
      AND showroom_id = $3
      AND status = 'active'
    `,
    [
      reset.temporary_password_hash,
      userId,
      showroomId
    ]
  );

  return {
    success: true,
    userId: user.id,
    showroomId: user.showroom_id,
    purpose: reset.purpose,
    mustChangePassword: true
  };
}

module.exports = {
  verifyAndConsumeTemporaryPassword
};
