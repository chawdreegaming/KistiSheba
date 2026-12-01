
"use strict";

const crypto = require("crypto");

const {
  hashPassword
} = require("../utils/password");

/*
=====================================================
KISTISHEBA
PASSWORD MANAGEMENT SERVICE
=====================================================

RULES:

1. Super Admin:
   - Owner-এর initial password তৈরি করতে পারবে।
   - Owner, Staff ও Customer-এর password reset
     করতে পারবে।
   - Password reset request অনুমোদনের পর
     নতুন temporary password তৈরি করবে।

2. Showroom Owner:
   - নিজের Showroom-এর Staff-এর initial password
     তৈরি করতে পারবে।
   - নিজের Showroom-এর Customer-এর initial password
     তৈরি করতে পারবে।
   - Forgot Password reset করতে পারবে না।

3. Temporary Password:
   - সময়ের ভিত্তিতে expire হবে না।
   - প্রথম সফল Login পর্যন্ত কার্যকর থাকবে।
   - প্রথম সফল Login-এর পর একবারই ব্যবহারযোগ্য।
   - Plain password শুধু একবার ফেরত দেওয়া হবে।

4. Password:
   - Database-এ শুধু bcrypt hash থাকবে।
   - Plain password কোনো Log-এ রাখা যাবে না।
=====================================================
*/

const VALID_PURPOSES = [
  "initial_password",
  "password_reset"
];

/*
=====================================================
GENERATE TEMPORARY PASSWORD
=====================================================
*/

function generateTemporaryPassword() {
  return crypto
    .randomBytes(18)
    .toString("base64url");
}

/*
=====================================================
CREATE TEMPORARY PASSWORD
=====================================================

This function must run inside a trusted transaction.

Super Admin:
- initial_password => Owner only
- password_reset   => Owner, Staff, Customer

Owner:
- initial_password => Staff, Customer only
- password_reset   => Not allowed

showroomId must come from trusted server-side
identity for Owner operations.
=====================================================
*/

async function createTemporaryPassword({
  client,
  targetUserId,
  showroomId,
  createdBy,
  createdByShowroomId = null,
  creatorRole,
  purpose = "initial_password"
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

  if (!VALID_PURPOSES.includes(purpose)) {
    throw new Error(
      "Invalid temporary password purpose."
    );
  }

  /*
  ---------------------------------------------------
  1. VERIFY CREATOR FROM DATABASE
  ---------------------------------------------------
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
  ---------------------------------------------------
  2. VERIFY TARGET ACCOUNT
  ---------------------------------------------------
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
  ---------------------------------------------------
  3. APPLY ROLE RULES
  ---------------------------------------------------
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
  ---------------------------------------------------
  4. GENERATE PASSWORD
  ---------------------------------------------------
  */

  const temporaryPassword =
    generateTemporaryPassword();

  const temporaryPasswordHash =
    await hashPassword(temporaryPassword);

  /*
  ---------------------------------------------------
  5. REVOKE PREVIOUS ACTIVE TEMPORARY PASSWORDS
  ---------------------------------------------------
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
  ---------------------------------------------------
  6. INVALIDATE OLD PERMANENT PASSWORD

  Important:
  A password reset must not allow the old
  permanent password to remain usable.
  ---------------------------------------------------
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
  ---------------------------------------------------
  7. CREATE TEMPORARY PASSWORD RECORD

  expires_at will be NULL.
  Migration 013 must be updated to allow this.
  ---------------------------------------------------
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
      purpose
    ]
  );

  if (resetResult.rowCount !== 1) {
    throw new Error(
      "Unable to create temporary password record."
    );
  }

  const reset = resetResult.rows[0];

  /*
  ---------------------------------------------------
  8. RETURN PASSWORD ONCE
  ---------------------------------------------------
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
