
"use strict";

const crypto = require("crypto");

const {
  hashPassword
} = require("../utils/password");

const TEMPORARY_PASSWORD_EXPIRY_MINUTES = 15;

/**
 * Generate a cryptographically secure temporary password.
 * Plain password is returned only once.
 */
function generateTemporaryPassword() {
  return crypto
    .randomBytes(18)
    .toString("base64url");
}

/**
 * Create a temporary password.
 *
 * SECURITY RULE:
 * Only Super Admin can create temporary passwords.
 * Target account must be a Showroom Owner.
 *
 * This function must run inside a trusted database
 * transaction using the verified Super Admin connection.
 */
async function createTemporaryPassword({
  client,
  targetUserId,
  showroomId,
  createdBy,
  createdByShowroomId = null,
  purpose = "password_reset"
}) {
  if (!client || typeof client.query !== "function") {
    throw new Error(
      "A valid database transaction client is required."
    );
  }

  if (!targetUserId || !showroomId || !createdBy) {
    throw new Error(
      "Target user, showroom and creator are required."
    );
  }

  if (
    !["initial_password", "password_reset"].includes(
      purpose
    )
  ) {
    throw new Error(
      "Invalid temporary password purpose."
    );
  }

  // Verify Super Admin identity from the database.
  const creatorResult = await client.query(
    `
    SELECT
      id,
      showroom_id,
      account_type,
      status

    FROM public.users

    WHERE id = $1

    FOR SHARE
    `,
    [createdBy]
  );

  if (creatorResult.rowCount !== 1) {
    throw new Error(
      "Super Admin account was not found."
    );
  }

  const creator = creatorResult.rows[0];

  if (
    creator.account_type !== "super_admin" ||
    creator.showroom_id !== null ||
    createdByShowroomId !== null ||
    creator.status !== "active"
  ) {
    throw new Error(
      "Only an active Super Admin can create temporary passwords."
    );
  }

  // Lock and verify the target Showroom Owner.
  const targetResult = await client.query(
    `
    SELECT
      id,
      showroom_id,
      account_type,
      status

    FROM public.users

    WHERE id = $1
      AND showroom_id = $2

    FOR UPDATE
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  if (targetResult.rowCount !== 1) {
    throw new Error(
      "Target account was not found in this showroom."
    );
  }

  const targetUser = targetResult.rows[0];

  if (targetUser.account_type !== "owner") {
    throw new Error(
      "Temporary password can only be created for a Showroom Owner."
    );
  }

  if (targetUser.status !== "active") {
    throw new Error(
      "Inactive Showroom Owner cannot receive a temporary password."
    );
  }

  // Generate a new temporary password.
  const temporaryPassword =
    generateTemporaryPassword();

  // Store only its bcrypt hash.
  const temporaryPasswordHash =
    await hashPassword(temporaryPassword);

  // Revoke all previous active temporary passwords.
  await client.query(
    `
    UPDATE public.temporary_password_resets

    SET
      status = CASE
        WHEN expires_at <= NOW() THEN 'expired'
        ELSE 'revoked'
      END,
      revoked_at = CASE
        WHEN expires_at > NOW() THEN NOW()
        ELSE revoked_at
      END

    WHERE user_id = $1
      AND showroom_id = $2
      AND status = 'active'
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  // Create a new temporary password record.
  const resetResult = await client.query(
    `
    INSERT INTO public.temporary_password_resets (
      user_id,
      showroom_id,
      created_by,
      created_by_showroom_id,
      temporary_password_hash,
      purpose,
      status,
      expires_at
    )
    VALUES (
      $1,
      $2,
      $3,
      NULL,
      $4,
      $5,
      'active',
      NOW() + ($6 * INTERVAL '1 minute')
    )
    RETURNING
      id,
      user_id,
      showroom_id,
      purpose,
      expires_at,
      created_at
    `,
    [
      targetUserId,
      showroomId,
      createdBy,
      temporaryPasswordHash,
      purpose,
      TEMPORARY_PASSWORD_EXPIRY_MINUTES
    ]
  );

  if (resetResult.rowCount !== 1) {
    throw new Error(
      "Unable to create temporary password."
    );
  }

  // Force the owner to change the temporary password.
  const updateUserResult = await client.query(
    `
    UPDATE public.users

    SET
      must_change_password = TRUE,
      auth_version = auth_version + 1,
      updated_at = NOW()

    WHERE id = $1
      AND showroom_id = $2
      AND account_type = 'owner'

    RETURNING id
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  if (updateUserResult.rowCount !== 1) {
    throw new Error(
      "Unable to update the Showroom Owner account."
    );
  }

  const resetRecord = resetResult.rows[0];

  // Return the plain password once to the authorized
  // Super Admin route. Never log or persist this value.
  return {
    resetId: resetRecord.id,
    userId: resetRecord.user_id,
    showroomId: resetRecord.showroom_id,
    purpose: resetRecord.purpose,
    expiresAt: resetRecord.expires_at,
    temporaryPassword,
    expiresInMinutes:
      TEMPORARY_PASSWORD_EXPIRY_MINUTES
  };
}

module.exports = {
  createTemporaryPassword,
  generateTemporaryPassword,
  TEMPORARY_PASSWORD_EXPIRY_MINUTES
};
