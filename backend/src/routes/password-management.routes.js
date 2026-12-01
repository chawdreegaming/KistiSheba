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

/*
=====================================================
AUDIT LOG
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
        ? "TEMPORARY_PASSWORD_CREATED"
        : "TEMPORARY_PASSWORD_RESET_CREATED",
      targetUserId,
      JSON.stringify({
        resetId,
        purpose,
        expiresInMinutes: 15
      })
    ]
  );
}

/*
=====================================================
POST /api/password-management/owner/:ownerId

SUPER ADMIN ONLY

Create temporary password for a Showroom Owner.

Body:
{
  "showroomId": "SHOWROOM_UUID",
  "purpose": "initial_password"
}

or:
{
  "showroomId": "SHOWROOM_UUID",
  "purpose": "password_reset"
}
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
        "Only Super Admin can manage Showroom Owner passwords."
      );
    }

    const ownerId = req.params.ownerId;

    const showroomId =
      typeof req.body.showroomId === "string"
        ? req.body.showroomId.trim()
        : "";

    const purpose =
      typeof req.body.purpose === "string"
        ? req.body.purpose.trim()
        : "password_reset";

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

    if (
      !["initial_password", "password_reset"].includes(
        purpose
      )
    ) {
      return sendError(
        res,
        400,
        "Invalid temporary password purpose."
      );
    }

    const client = await getAdminClient();

    try {
      await client.query("BEGIN");

      const temporaryPassword =
        await createTemporaryPassword({
          client,
          targetUserId: ownerId,
          showroomId,
          createdBy: req.user.userId,
          createdByShowroomId: null,
          purpose
        });

      await createPasswordAuditLog({
        client,
        showroomId,
        actorUserId: req.user.userId,
        targetUserId: ownerId,
        purpose,
        resetId: temporaryPassword.resetId
      });

      await client.query("COMMIT");

      return res.status(201).json({
        success: true,
        message:
          "Temporary password created successfully. Share it privately with the Showroom Owner.",
        temporaryPassword: {
          userId: temporaryPassword.userId,
          password: temporaryPassword.temporaryPassword,
          expiresAt: temporaryPassword.expiresAt,
          expiresInMinutes:
            temporaryPassword.expiresInMinutes,
          mustChangeAfterLogin: true
        }
      });

    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {}

      console.error(
        "Super Admin temporary password error:",
        error.message
      );

      const statusCode = error.statusCode || 400;

      return sendError(
        res,
        statusCode,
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
POST /api/password-management/user/:userId

SHOWROOM OWNER ONLY

Create temporary password for Staff or Customer
inside the Owner's own showroom.

Body:
{
  "purpose": "initial_password"
}

or:
{
  "purpose": "password_reset"
}

Showroom ID is taken from the authenticated
Owner's server-verified identity. It is not
accepted from the request body.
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
        "Only the Showroom Owner can manage Staff or Customer passwords."
      );
    }

    const targetUserId = req.params.userId;

    const purpose =
      typeof req.body.purpose === "string"
        ? req.body.purpose.trim()
        : "password_reset";

    if (!validUUID(targetUserId)) {
      return sendError(
        res,
        400,
        "Invalid target user ID."
      );
    }

    if (
      !["initial_password", "password_reset"].includes(
        purpose
      )
    ) {
      return sendError(
        res,
        400,
        "Invalid temporary password purpose."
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
              purpose
            });

          await createPasswordAuditLog({
            client,
            showroomId: identity.tenantId,
            actorUserId: identity.userId,
            targetUserId,
            purpose,
            resetId: temporaryPassword.resetId
          });

          return temporaryPassword;
        }
      );

      return res.status(201).json({
        success: true,
        message:
          "Temporary password created successfully. Share it privately with the user.",
        temporaryPassword: {
          userId: result.userId,
          password: result.temporaryPassword,
          expiresAt: result.expiresAt,
          expiresInMinutes: result.expiresInMinutes,
          mustChangeAfterLogin: true
        }
      });

    } catch (error) {
      if (error.statusCode) {
        return sendError(
          res,
          error.statusCode,
          error.message
        );
      }

      console.error(
        "Owner temporary password error:",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to create temporary password."
      );
    }
  }
);

module.exports = router;
