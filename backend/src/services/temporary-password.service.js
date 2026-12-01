
"use strict";

const {
  verifyPassword
} = require("../utils/password");

/*
=====================================================
KISTISHEBA
TEMPORARY PASSWORD SERVICE
=====================================================

RULES:

1. Temporary Password has no time-based expiry.
2. It remains valid until the first successful login.
3. It can only be consumed once.
4. Only active Owner, Staff and Customer accounts
   can use showroom temporary passwords.
5. Owner initial password:
   Mandatory password change after first login.
6. Staff/Customer initial password:
   Password change is optional.
7. Super Admin-approved password reset:
   Mandatory password change after first login.

IMPORTANT:
Call this function inside a trusted PostgreSQL
transaction.
=====================================================
*/

async function verifyAndConsumeTemporaryPassword({
  client,
  userId,
  showroomId,
  temporaryPassword
}) {
  /*
  ---------------------------------------------------
  1. VALIDATE INPUT
  ---------------------------------------------------
  */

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

  /*
  ---------------------------------------------------
  2. LOCK ACTIVE TEMPORARY PASSWORD RECORD

  No expiry condition is used.
  ---------------------------------------------------
  */

  const resetResult = await client.query(
    `
    SELECT
      id,
      user_id,
      showroom_id,
      temporary_password_hash,
      purpose,
      status,
      created_at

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

  /*
  ---------------------------------------------------
  3. VERIFY PURPOSE
  ---------------------------------------------------
  */

  if (
    !["initial_password", "password_reset"].includes(
      reset.purpose
    )
  ) {
    return {
      success: false,
      reason: "INVALID_PASSWORD_PURPOSE"
    };
  }

  /*
  ---------------------------------------------------
  4. VERIFY SUPPLIED PASSWORD
  ---------------------------------------------------
  */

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

  /*
  ---------------------------------------------------
  5. LOCK AND VERIFY TARGET USER
  ---------------------------------------------------
  */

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

  /*
  ---------------------------------------------------
  6. DETERMINE PASSWORD CHANGE REQUIREMENT
  ---------------------------------------------------
  */

  let mustChangePassword = false;

  if (reset.purpose === "password_reset") {
    // Every Super Admin-approved reset requires change.
    mustChangePassword = true;

  } else if (
    reset.purpose === "initial_password" &&
    user.account_type === "owner"
  ) {
    // Owner must change initial password.
    mustChangePassword = true;

  } else {
    // Staff and Customer may keep their initial password.
    mustChangePassword = false;
  }

  /*
  ---------------------------------------------------
  7. CONSUME TEMPORARY PASSWORD ONCE

  No expiry condition is used.
  ---------------------------------------------------
  */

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

  /*
  ---------------------------------------------------
  8. UPDATE USER ACCOUNT

  IMPORTANT SECURITY RULE:

  Owner initial password and password reset:
  - Temporary password is consumed.
  - Its hash is NOT saved as permanent password.
  - password_hash remains NULL.
  - User must change password.

  Staff/Customer initial password:
  - Temporary password is consumed.
  - Its hash becomes their permanent password.
  - They may change it voluntarily later.
  ---------------------------------------------------
  */

  const updateUserResult = await client.query(
    `
    UPDATE public.users

    SET
      password_hash = CASE
        WHEN $1 = TRUE THEN NULL
        ELSE $2
      END,

      must_change_password = $1,

      auth_version = COALESCE(auth_version, 1) + 1,

      updated_at = NOW()

    WHERE id = $3
      AND showroom_id = $4
      AND status = 'active'

    RETURNING
      id,
      showroom_id,
      account_type,
      must_change_password,
      auth_version
    `,
    [
      mustChangePassword,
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

  const updatedUser = updateUserResult.rows[0];

  /*
  ---------------------------------------------------
  9. SUCCESS
  ---------------------------------------------------
  */

  return {
    success: true,
    userId: updatedUser.id,
    showroomId: updatedUser.showroom_id,
    accountType: updatedUser.account_type,
    purpose: reset.purpose,
    mustChangePassword:
      updatedUser.must_change_password === true,
    authVersion: Number(updatedUser.auth_version)
  };
}

module.exports = {
  verifyAndConsumeTemporaryPassword
};
