
"use strict";

const express = require("express");

const { getAdminClient } = require("../config/database");
const { authenticateToken } = require("../middleware/auth");
const { withTenantTransaction } = require("../database/tenant-transaction");
const { createTemporaryPassword } = require("../services/password-management.service");

const router = express.Router();

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const VALID_PURPOSES = new Set([
  "initial_password",
  "password_reset"
]);

const VALID_REQUEST_STATUSES = new Set([
  "pending",
  "approved",
  "rejected",
  "completed",
  "cancelled"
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
    typeof body?.purpose === "string"
      ? body.purpose.trim()
      : defaultValue;

  return VALID_PURPOSES.has(purpose) ? purpose : null;
}

function requireSuperAdmin(req, res) {
  if (req.user?.role !== "super_admin") {
    sendError(
      res,
      403,
      "Only Super Admin can perform this action."
    );

    return false;
  }

  return true;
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
      mustChangeAfterLogin: result.mustChangeAfterLogin
    }
  });
}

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

async function createRequestAuditLog({
  client,
  showroomId,
  actorUserId,
  requestId,
  action,
  oldStatus,
  newStatus,
  rejectionReason = null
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
      'password_reset_request',
      $4,
      $5::jsonb,
      $6::jsonb
    )
    `,
    [
      showroomId,
      actorUserId,
      action,
      requestId,
      JSON.stringify({
        status: oldStatus
      }),
      JSON.stringify({
        status: newStatus,
        rejectionReason
      })
    ]
  );
}

/*
=====================================================
1. SUPER ADMIN: LIST PASSWORD RESET REQUESTS
=====================================================

GET /api/password-management/requests?status=pending

Supported:
pending, approved, rejected, completed, cancelled

Phone number is masked.
Password hashes are never returned.
=====================================================
*/

router.get(
  "/requests",
  authenticateToken,
  async (req, res) => {
    if (!requireSuperAdmin(req, res)) {
      return;
    }

    const status =
      typeof req.query.status === "string"
        ? req.query.status.trim().toLowerCase()
        : "pending";

    if (!VALID_REQUEST_STATUSES.has(status)) {
      return sendError(res, 400, "Invalid request status.");
    }

    let client;

    try {
      client = await getAdminClient();

      const result = await client.query(
        `
        SELECT
          pr.id AS request_id,
          pr.user_id,
          pr.showroom_id,
          pr.status,
          pr.reviewed_by,
          pr.reviewed_at,
          pr.rejection_reason,
          pr.created_at,
          pr.updated_at,

          u.user_code,
          u.full_name,
          u.account_type,
          u.status AS account_status,

          CASE
            WHEN u.phone IS NULL OR length(u.phone) < 5
              THEN NULL
            ELSE
              left(u.phone, 3)
              || repeat('*', GREATEST(length(u.phone) - 5, 2))
              || right(u.phone, 2)
          END AS masked_phone,

          s.name AS showroom_name,
          s.showroom_code

        FROM public.password_reset_requests pr

        INNER JOIN public.users u
          ON u.id = pr.user_id
         AND u.showroom_id = pr.showroom_id

        INNER JOIN public.showrooms s
          ON s.id = pr.showroom_id

        WHERE pr.status = $1

        ORDER BY pr.created_at ASC
        LIMIT 200
        `,
        [status]
      );

      return res.json({
        success: true,
        status,
        count: result.rowCount,
        requests: result.rows
      });

    } catch (error) {
      console.error(
        "Password reset request list error:",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to load password reset requests."
      );

    } finally {
      if (client) client.release();
    }
  }
);

/*
=====================================================
2. SUPER ADMIN: APPROVE OR REJECT REQUEST
=====================================================

PATCH /api/password-management/requests/:requestId/review

Approve:
{ "decision": "approve" }

Reject:
{
  "decision": "reject",
  "rejectionReason": "Account details could not be verified."
}

Only pending requests can be reviewed.
=====================================================
*/

router.patch(
  "/requests/:requestId/review",
  authenticateToken,
  async (req, res) => {
    if (!requireSuperAdmin(req, res)) {
      return;
    }

    const requestId = req.params.requestId;

    if (!validUUID(requestId)) {
      return sendError(
        res,
        400,
        "Invalid password reset request ID."
      );
    }

    const decision =
      typeof req.body?.decision === "string"
        ? req.body.decision.trim().toLowerCase()
        : "";

    if (!["approve", "reject"].includes(decision)) {
      return sendError(
        res,
        400,
        "Decision must be approve or reject."
      );
    }

    const rejectionReason =
      typeof req.body?.rejectionReason === "string"
        ? req.body.rejectionReason.trim()
        : "";

    if (decision === "reject" && !rejectionReason) {
      return sendError(
        res,
        400,
        "A rejection reason is required."
      );
    }

    if (rejectionReason.length > 1000) {
      return sendError(
        res,
        400,
        "Rejection reason is too long."
      );
    }

    let client;

    try {
      client = await getAdminClient();

      await client.query("BEGIN");

      const requestResult = await client.query(
        `
        SELECT id, user_id, showroom_id, status
        FROM public.password_reset_requests
        WHERE id = $1
        FOR UPDATE
        `,
        [requestId]
      );

      if (requestResult.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          404,
          "Password reset request was not found."
        );
      }

      const request = requestResult.rows[0];

      if (request.status !== "pending") {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "This request has already been reviewed or closed."
        );
      }

      const newStatus =
        decision === "approve" ? "approved" : "rejected";

      const savedReason =
        decision === "reject" ? rejectionReason : null;

      await client.query(
        `
        UPDATE public.password_reset_requests
        SET
          status = $2,
          reviewed_by = $3,
          reviewed_at = NOW(),
          rejection_reason = $4
        WHERE id = $1
        `,
        [
          requestId,
          newStatus,
          req.user.userId,
          savedReason
        ]
      );

      await createRequestAuditLog({
        client,
        showroomId: request.showroom_id,
        actorUserId: req.user.userId,
        requestId,
        action:
          decision === "approve"
            ? "PASSWORD_RESET_REQUEST_APPROVED"
            : "PASSWORD_RESET_REQUEST_REJECTED",
        oldStatus: "pending",
        newStatus,
        rejectionReason: savedReason
      });

      await client.query("COMMIT");

      return res.json({
        success: true,
        message:
          decision === "approve"
            ? "Password reset request approved successfully."
            : "Password reset request rejected successfully.",
        request: {
          id: requestId,
          status: newStatus,
          reviewedBy: req.user.userId,
          rejectionReason: savedReason
        }
      });

    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (_) {}
      }

      console.error(
        "Password reset request review error:",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to review password reset request."
      );

    } finally {
      if (client) client.release();
    }
  }
);

/*
=====================================================
3. SUPER ADMIN: CREATE PASSWORD FROM APPROVED REQUEST
=====================================================

POST /api/password-management/requests/:requestId/temporary-password

Rules:
1. Request must be approved.
2. Request is locked during processing.
3. Password is linked to the exact approved request.
4. Request becomes completed.
5. Same request cannot be used again.

Migration 016 and the trigger correction migration
must be applied before enabling this endpoint.
=====================================================
*/

router.post(
  "/requests/:requestId/temporary-password",
  authenticateToken,
  async (req, res) => {
    if (!requireSuperAdmin(req, res)) {
      return;
    }

    const requestId = req.params.requestId;

    if (!validUUID(requestId)) {
      return sendError(
        res,
        400,
        "Invalid password reset request ID."
      );
    }

    let client;

    try {
      client = await getAdminClient();

      await client.query("BEGIN");

      const requestResult = await client.query(
        `
        SELECT
          id,
          user_id,
          showroom_id,
          status,
          reviewed_by,
          reviewed_at
        FROM public.password_reset_requests
        WHERE id = $1
        FOR UPDATE
        `,
        [requestId]
      );

      if (requestResult.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          404,
          "Password reset request was not found."
        );
      }

      const request = requestResult.rows[0];

      if (request.status !== "approved") {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "Only an approved request can receive a temporary password."
        );
      }

      if (!request.reviewed_by || !request.reviewed_at) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "This request has no valid approval record."
        );
      }

      /*
       * IMPORTANT:
       * Pass requestId to the service.
       * The service checks that this exact request is
       * approved, belongs to this user/showroom,
       * and has not already been used.
       */
      const temporaryPassword =
        await createTemporaryPassword({
          client,
          targetUserId: request.user_id,
          showroomId: request.showroom_id,
          createdBy: req.user.userId,
          createdByShowroomId: null,
          creatorRole: "super_admin",
          purpose: "password_reset",
          passwordResetRequestId: requestId
        });

      const updateResult = await client.query(
        `
        UPDATE public.password_reset_requests
        SET
          status = 'completed',
          temporary_password_reset_id = $2
        WHERE id = $1
          AND status = 'approved'
          AND temporary_password_reset_id IS NULL
        RETURNING id
        `,
        [
          requestId,
          temporaryPassword.resetId
        ]
      );

      if (updateResult.rowCount !== 1) {
        const error = new Error(
          "Unable to complete the approved password reset request."
        );

        error.statusCode = 409;
        throw error;
      }

      await createPasswordAuditLog({
        client,
        showroomId: request.showroom_id,
        actorUserId: req.user.userId,
        targetUserId: request.user_id,
        purpose: "password_reset",
        resetId: temporaryPassword.resetId
      });

      await createRequestAuditLog({
        client,
        showroomId: request.showroom_id,
        actorUserId: req.user.userId,
        requestId,
        action: "PASSWORD_RESET_REQUEST_COMPLETED",
        oldStatus: "approved",
        newStatus: "completed"
      });

      await client.query("COMMIT");

      return sendTemporaryPassword(
        res,
        temporaryPassword
      );

    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (_) {}
      }

      console.error(
        "Approved password reset creation error:",
        error.message
      );

      return sendError(
        res,
        error.statusCode || 500,
        error.statusCode
          ? error.message
          : "Unable to create temporary password from this request."
      );

    } finally {
      if (client) client.release();
    }
  }
);

/*
=====================================================
4. SUPER ADMIN: CREATE OWNER INITIAL PASSWORD
=====================================================

POST /api/password-management/admin/user/:userId

Only initial_password is allowed here.
Forgot Password must use an approved request.
=====================================================
*/

router.post(
  "/admin/user/:userId",
  authenticateToken,
  async (req, res) => {
    if (!requireSuperAdmin(req, res)) {
      return;
    }

    const targetUserId = req.params.userId;

    const showroomId =
      typeof req.body?.showroomId === "string"
        ? req.body.showroomId.trim()
        : "";

    const purpose = readPurpose(req.body);

    if (!validUUID(targetUserId) || !validUUID(showroomId)) {
      return sendError(
        res,
        400,
        "A valid User ID and Showroom ID are required."
      );
    }

    if (purpose !== "initial_password") {
      return sendError(
        res,
        403,
        "Password reset can only be created from an approved Forgot Password request."
      );
    }

    let client;

    try {
      client = await getAdminClient();

      await client.query("BEGIN");

      const result = await createTemporaryPassword({
        client,
        targetUserId,
        showroomId,
        createdBy: req.user.userId,
        createdByShowroomId: null,
        creatorRole: "super_admin",
        purpose: "initial_password"
      });

      await createPasswordAuditLog({
        client,
        showroomId,
        actorUserId: req.user.userId,
        targetUserId,
        purpose: "initial_password",
        resetId: result.resetId
      });

      await client.query("COMMIT");

      return sendTemporaryPassword(res, result);

    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (_) {}
      }

      console.error(
        "Super Admin initial password error:",
        error.message
      );

      return sendError(
        res,
        error.statusCode || 400,
        error.statusCode
          ? error.message
          : "Unable to create Owner initial password."
      );

    } finally {
      if (client) client.release();
    }
  }
);

/*
=====================================================
5. SUPER ADMIN OWNER COMPATIBILITY ROUTE
=====================================================

POST /api/password-management/owner/:ownerId

Retained for existing frontend calls.
Only Owner initial password is allowed.
=====================================================
*/

router.post(
  "/owner/:ownerId",
  authenticateToken,
  async (req, res) => {
    if (!requireSuperAdmin(req, res)) {
      return;
    }

    const ownerId = req.params.ownerId;

    const showroomId =
      typeof req.body?.showroomId === "string"
        ? req.body.showroomId.trim()
        : "";

    const purpose = readPurpose(req.body);

    if (!validUUID(ownerId) || !validUUID(showroomId)) {
      return sendError(
        res,
        400,
        "A valid Owner ID and Showroom ID are required."
      );
    }

    if (purpose !== "initial_password") {
      return sendError(
        res,
        403,
        "Password reset can only be created from an approved Forgot Password request."
      );
    }

    let client;

    try {
      client = await getAdminClient();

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
        purpose: "initial_password"
      });

      await createPasswordAuditLog({
        client,
        showroomId,
        actorUserId: req.user.userId,
        targetUserId: ownerId,
        purpose: "initial_password",
        resetId: result.resetId
      });

      await client.query("COMMIT");

      return sendTemporaryPassword(res, result);

    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (_) {}
      }

      console.error(
        "Super Admin Owner initial password error:",
        error.message
      );

      return sendError(
        res,
        error.statusCode || 400,
        error.statusCode
          ? error.message
          : "Unable to create Owner initial password."
      );

    } finally {
      if (client) client.release();
    }
  }
);

/*
=====================================================
6. SHOWROOM OWNER: STAFF / CUSTOMER INITIAL PASSWORD
=====================================================

POST /api/password-management/user/:userId

Owner can ONLY create initial passwords for:
- Staff
- Customer

Owner cannot reset forgotten passwords.
=====================================================
*/

router.post(
  "/user/:userId",
  authenticateToken,
  async (req, res) => {
    if (req.user?.role !== "owner") {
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
        "Owner initial password error:",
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
