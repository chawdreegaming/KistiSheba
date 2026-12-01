
"use strict";

const crypto = require("crypto");

const {
  hashPassword
} = require("../utils/password");

const VALID_PURPOSES = new Set([
  "initial_password",
  "password_reset"
]);

function generateTemporaryPassword() {
  return crypto
    .randomBytes(18)
    .toString("base64url");
}

async function createTemporaryPassword({
  client,
  targetUserId,
  showroomId,
  createdBy,
  createdByShowroomId = null,
  creatorRole,
  purpose = "initial_password",
  passwordResetRequestId = null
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

  if (!["super_admin", "owner"].includes(creatorRole)) {
    throw new Error(
      "Invalid password creator role."
    );
  }

  if (!VALID_PURPOSES.has(purpose)) {
    throw new Error(
      "Invalid temporary password purpose."
    );
  }

  /*
  =====================================================
  1. VERIFY CREATOR
  =====================================================
  */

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
      "Password creator account was not found."
    );
  }

  const creator = creatorResult.rows[0];

  if (
    creator.status !== "active" ||
    creator.account_type !== creatorRole
  ) {
    throw new Error(
      "Password creator is not authorized."
    );
  }

  if (
    creatorRole === "super_admin" &&
    (
      creator.showroom_id !== null ||
      createdByShowroomId !== null
    )
  ) {
    throw new Error(
      "Invalid Super Admin identity."
    );
  }

  if (
    creatorRole === "owner" &&
    (
      !creator.showroom_id ||
      creator.showroom_id !== createdByShowroomId
    )
  ) {
    throw new Error(
      "Owner showroom identity mismatch."
    );
  }

  /*
  =====================================================
  2. VERIFY TARGET ACCOUNT
  =====================================================
  */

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

  const target = targetResult.rows[0];

  if (target.status !== "active") {
    throw new Error(
      "Inactive accounts cannot receive temporary passwords."
    );
  }

  if (
    !["owner", "staff", "customer"].includes(
      target.account_type
    )
  ) {
    throw new Error(
      "Invalid target account type."
    );
  }

  /*
  =====================================================
  3. VERIFY ROLE PERMISSIONS
  =====================================================
  */

  if (creatorRole === "super_admin") {
    if (
      purpose === "initial_password" &&
      target.account_type !== "owner"
    ) {
      throw new Error(
        "Super Admin can create initial passwords only for Owners."
      );
    }

    if (
      purpose === "password_reset" &&
      !["owner", "staff", "customer"].includes(
        target.account_type
      )
    ) {
      throw new Error(
        "Invalid account for password reset."
      );
    }
  }

  if (creatorRole === "owner") {
    if (purpose !== "initial_password") {
      throw new Error(
        "Owner cannot reset forgotten passwords."
      );
    }

    if (
      !["staff", "customer"].includes(
        target.account_type
      )
    ) {
      throw new Error(
        "Owner can create initial passwords only for Staff and Customers."
      );
    }

    if (target.showroom_id !== creator.showroom_id) {
      throw new Error(
        "Owner cannot manage another showroom account."
      );
    }
  }

  /*
  =====================================================
  4. REQUIRE APPROVED REQUEST FOR PASSWORD RESET
  =====================================================

  Password reset is possible only through an approved
  Super Admin request.

  The request is locked until transaction completion.
  =====================================================
  */

  if (purpose === "password_reset") {
    if (creatorRole !== "super_admin") {
      throw new Error(
        "Only Super Admin can process password reset requests."
      );
    }

    if (!passwordResetRequestId) {
      throw new Error(
        "An approved password reset request is required."
      );
    }

    const approvalResult = await client.query(
      `
      SELECT
        id,
        user_id,
        showroom_id,
        status,
        reviewed_by,
        reviewed_at,
        temporary_password_reset_id

      FROM public.password_reset_requests

      WHERE id = $1

      FOR UPDATE
      `,
      [passwordResetRequestId]
    );

    if (approvalResult.rowCount !== 1) {
      throw new Error(
        "Password reset approval request was not found."
      );
    }

    const approval = approvalResult.rows[0];

    if (approval.status !== "approved") {
      throw new Error(
        "Password reset request has not been approved."
      );
    }

    if (
      approval.user_id !== targetUserId ||
      approval.showroom_id !== showroomId
    ) {
      throw new Error(
        "Approved request does not match the target account."
      );
    }

    if (approval.temporary_password_reset_id !== null) {
      throw new Error(
        "This approved request has already been used."
      );
    }

    if (!approval.reviewed_by || !approval.reviewed_at) {
      throw new Error(
        "The password reset approval record is incomplete."
      );
    }

    if (approval.reviewed_by !== createdBy) {
      throw new Error(
        "Only the Super Admin who approved this request can process it."
      );
    }

  } else if (passwordResetRequestId !== null) {
    throw new Error(
      "Initial password creation cannot use a reset request."
    );
  }

  /*
  =====================================================
  5. GENERATE TEMPORARY PASSWORD
  =====================================================
  */

  const temporaryPassword =
    generateTemporaryPassword();

  const temporaryPasswordHash =
    await hashPassword(temporaryPassword);

  /*
  =====================================================
  6. REVOKE PREVIOUS ACTIVE TEMPORARY PASSWORDS
  =====================================================
  */

  await client.query(
    `
    UPDATE public.temporary_password_resets

    SET
      status = 'revoked',
      revoked_at = NOW()

    WHERE user_id = $1
      AND showroom_id = $2
      AND status = 'active'
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  /*
  =====================================================
  7. INVALIDATE OLD PERMANENT PASSWORD
  =====================================================
  */

  const mustChangePassword =
    purpose === "password_reset" ||
    (
      purpose === "initial_password" &&
      target.account_type === "owner"
    );

  const updateUserResult = await client.query(
    `
    UPDATE public.users

    SET
      password_hash = NULL,
      must_change_password = $1,
      auth_version = auth_version + 1,
      updated_at = NOW()

    WHERE id = $2
      AND showroom_id = $3
      AND status = 'active'

    RETURNING id
    `,
    [
      mustChangePassword,
      targetUserId,
      showroomId
    ]
  );

  if (updateUserResult.rowCount !== 1) {
    throw new Error(
      "Unable to prepare target account for temporary password."
    );
  }

  /*
  =====================================================
  8. CREATE TEMPORARY PASSWORD RECORD
  =====================================================

  expires_at = NULL

  Password remains valid until first successful use.

  password_reset_request_id:
  - NULL for initial password.
  - Exact approved request ID for password reset.
  =====================================================
  */

  const resetResult = await client.query(
    `
    INSERT INTO public.temporary_password_resets (
      user_id,
      showroom_id,
      created_by,
      created_by_showroom_id,
      temporary_password_hash,
      purpose,
      password_reset_request_id,
      status,
      expires_at
    )
    VALUES (
      $1,
      $2,
      $3,
      $4,
      $5,
      $6,
      $7,
      'active',
      NULL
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
      createdByShowroomId,
      temporaryPasswordHash,
      purpose,
      passwordResetRequestId
    ]
  );

  if (resetResult.rowCount !== 1) {
    throw new Error(
      "Unable to create temporary password record."
    );
  }

  const reset = resetResult.rows[0];

  /*
  =====================================================
  9. RETURN PASSWORD ONCE
  =====================================================

  Never store or log the plain temporary password.
  The caller receives it once after transaction commit.
  =====================================================
  */

  return {
    resetId: reset.id,
    userId: reset.user_id,
    showroomId: reset.showroom_id,
    purpose: reset.purpose,
    expiresAt: null,
    temporaryPassword,
    mustChangeAfterLogin: mustChangePassword
  };
}

module.exports = {
  createTemporaryPassword,
  generateTemporaryPassword
};
