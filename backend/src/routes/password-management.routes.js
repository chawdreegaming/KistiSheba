
"use strict";

const express = require("express");

const {
  getAdminClient
} = require("../config/database");

const {
  authenticateToken
} = require("../middleware/auth");

const {
  withTenantTransaction
} = require("../database/tenant-transaction");

const {
  createTemporaryPassword
} = require("../services/password-management.service");

const router = express.Router();

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const VALID_PURPOSES = new Set([
  "initial_password",
  "password_reset"
]);

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

function validUUID(value) {
  return (
    typeof value === "string" &&
    UUID_PATTERN.test(value)
  );
}

function readPurpose(body, defaultValue = "initial_password") {
  const purpose =
    typeof body.purpose === "string"
      ? body.purpose.trim()
      : defaultValue;

  return VALID_PURPOSES.has(purpose)
    ? purpose
    : null;
}

function sendTemporaryPassword(res, result) {
  res.set("Cache-Control", "no-store, private");
  res.set("Pragma", "no-cache");

  return res.status(201).json({
    success: true,
    message:
      "Temporary password created successfully. Share it privately with the user.",
    temporaryPassword: {
      userId: result.userId,
      password: result.temporaryPassword,
      purpose: result.purpose,
      expiresAt: null,
      mustChangeAfterLogin:
        result.mustChangeAfterLogin
    }
  });
}

/*
=====================================================
AUDIT LOG
=====================================================

Never store the plain temporary password.

Only store:
- Reset ID
- Purpose
- Target user
- Actor
- Creation event
=====================================================
*/

async function createPasswordAuditLog({
  client,
  showroomId,
  actorUserId,
  targetUserId,
  purpose,
  resetId
}) {
  await client.query(
    `
    INSERT INTO public.audit_logs (
      showroom_id,
      actor_user_id,
      action,
      entity_type,
      entity_id,
      old_data,
      new_data
    )
    VALUES (
      $1,
      $2,
      $3,
      'user',
      $4,
      NULL,
      $5::jsonb
    )
    `,
    [
      showroomId,
      actorUserId,
      purpose === "initial_password"
        ? "INITIAL_PASSWORD_CREATED"
        : "PASSWORD_RESET_TEMPORARY_PASSWORD_CREATED",
      targetUserId,
      JSON.stringify({
        resetId,
        purpose,
        expiresAt: null
      })
    ]
  );
}

/*
=====================================================
SUPER ADMIN PASSWORD MANAGEMENT
=====================================================

POST /api/password-management/admin/user/:userId

Super Admin can:

A. Create initial password for Owner:
{
  "showroomId": "SHOWROOM_UUID",
  "purpose": "initial_password"
}

B. Create reset password for Owner, Staff or Customer:
{
  "showroomId": "SHOWROOM_UUID",
  "purpose": "password_reset"
}

Forgot Password request must be approved
before using purpose = password_reset.

Showroom ID is required here because Super Admin
manages accounts across different showrooms.
=====================================================
*/

router.post(
  "/admin/user/:userId",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "super_admin") {
      return sendError(
        res,
        403,
        "Only Super Admin can perform this action."
      );
    }

    const targetUserId = req.params.userId;

    const showroomId =
      typeof req.body.showroomId === "string"
        ? req.body.showroomId.trim()
        : "";

    const purpose = readPurpose(req.body);

    if (
      !validUUID(targetUserId) ||
      !validUUID(showroomId)
    ) {
      return sendError(
        res,
        400,
        "A valid User ID and Showroom ID are required."
      );
    }

    if (!purpose) {
      return sendError(
        res,
        400,
        "Invalid temporary password purpose."
      );
    }

    const client = await getAdminClient();

    try {
      await client.query("BEGIN");

      const result = await createTemporaryPassword({
        client,
        targetUserId,
        showroomId,
        createdBy: req.user.userId,
        createdByShowroomId: null,
        creatorRole: "super_admin",
        purpose
      });

      await createPasswordAuditLog({
        client,
        showroomId,
        actorUserId: req.user.userId,
        targetUserId,
        purpose,
        resetId: result.resetId
      });

      await client.query("COMMIT");

      return sendTemporaryPassword(res, result);

    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {}

      console.error(
        "Super Admin password management error:",
        error.message
      );

      return sendError(
        res,
        error.statusCode || 400,
        error.statusCode
          ? error.message
          : "Unable to create temporary password."
      );

    } finally {
      client.release();
    }
  }
);

/*
=====================================================
SUPER ADMIN OWNER COMPATIBILITY ROUTE
=====================================================

POST /api/password-management/owner/:ownerId

This route is retained for existing frontend calls.

Only Owner initial password or Owner password reset
can be created through this route.
=====================================================
*/

router.post(
  "/owner/:ownerId",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "super_admin") {
      return sendError(
        res,
        403,
        "Only Super Admin can manage Owner passwords."
      );
    }

    const ownerId = req.params.ownerId;

    const showroomId =
      typeof req.body.showroomId === "string"
        ? req.body.showroomId.trim()
        : "";

    const purpose = readPurpose(req.body);

    if (
      !validUUID(ownerId) ||
      !validUUID(showroomId)
    ) {
      return sendError(
        res,
        400,
        "A valid Owner ID and Showroom ID are required."
      );
    }

    if (!purpose) {
      return sendError(
        res,
        400,
        "Invalid temporary password purpose."
      );
    }

    const client = await getAdminClient();

    try {
      await client.query("BEGIN");

      const targetCheck = await client.query(
        `
        SELECT id

        FROM public.users

        WHERE id = $1
          AND showroom_id = $2
          AND account_type = 'owner'

        FOR UPDATE
        `,
        [ownerId, showroomId]
      );

      if (targetCheck.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          404,
          "Showroom Owner was not found."
        );
      }

      const result = await createTemporaryPassword({
        client,
        targetUserId: ownerId,
        showroomId,
        createdBy: req.user.userId,
        createdByShowroomId: null,
        creatorRole: "super_admin",
        purpose
      });

      await createPasswordAuditLog({
        client,
        showroomId,
        actorUserId: req.user.userId,
        targetUserId: ownerId,
        purpose,
        resetId: result.resetId
      });

      await client.query("COMMIT");

      return sendTemporaryPassword(res, result);

    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {}

      console.error(
        "Super Admin Owner password error:",
        error.message
      );

      return sendError(
        res,
        error.statusCode || 400,
        error.statusCode
          ? error.message
          : "Unable to create Owner temporary password."
      );

    } finally {
      client.release();
    }
  }
);

/*
=====================================================
SHOWROOM OWNER PASSWORD MANAGEMENT
=====================================================

POST /api/password-management/user/:userId

Owner can ONLY create initial passwords for:
- Staff
- Customer

Owner cannot reset forgotten passwords.

Showroom ID comes from authenticated server-side
tenant identity, never from request body.

Body:
{
  "purpose": "initial_password"
}
=====================================================
*/

router.post(
  "/user/:userId",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "owner") {
      return sendError(
        res,
        403,
        "Only the Showroom Owner can create Staff or Customer initial passwords."
      );
    }

    const targetUserId = req.params.userId;

    const purpose = readPurpose(
      req.body,
      "initial_password"
    );

    if (!validUUID(targetUserId)) {
      return sendError(
        res,
        400,
        "Invalid target User ID."
      );
    }

    if (purpose !== "initial_password") {
      return sendError(
        res,
        403,
        "Owner can create initial passwords only. Forgot Password requests must be handled by Super Admin."
      );
    }

    try {
      const result = await withTenantTransaction(
        req,
        async (client, identity) => {
          if (identity.role !== "owner") {
            const error = new Error(
              "Only the Showroom Owner can perform this action."
            );

            error.statusCode = 403;
            throw error;
          }

          const temporaryPassword =
            await createTemporaryPassword({
              client,
              targetUserId,
              showroomId: identity.tenantId,
              createdBy: identity.userId,
              createdByShowroomId: identity.tenantId,
              creatorRole: "owner",
              purpose: "initial_password"
            });

          await createPasswordAuditLog({
            client,
            showroomId: identity.tenantId,
            actorUserId: identity.userId,
            targetUserId,
            purpose: "initial_password",
            resetId: temporaryPassword.resetId
          });

          return temporaryPassword;
        }
      );

      return sendTemporaryPassword(res, result);

    } catch (error) {
      if (error.statusCode) {
        return sendError(
          res,
          error.statusCode,
          error.message
        );
      }

      console.error(
        "Owner password management error:",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to create initial password."
      );
    }
  }
);

module.exports = router;
