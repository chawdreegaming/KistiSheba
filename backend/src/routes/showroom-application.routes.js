
"use strict";

const express = require("express");
const crypto = require("crypto");

const {
  query,
  getAdminClient
} = require("../config/database");

const {
  authenticateToken
} = require("../middleware/auth");

const router = express.Router();

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

function cleanString(value, maxLength = 200) {
  if (typeof value !== "string") {
    return "";
  }

  return value.trim().slice(0, maxLength);
}

function generateCode(prefix) {
  return `${prefix}-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
}

function validEmail(email) {
  if (!email) return true;

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validPhone(phone) {
  return /^\+?[0-9]{8,15}$/.test(phone);
}


/*
=====================================================
POST /api/showroom-applications
Submit a new showroom application.
Public endpoint.
=====================================================
*/

router.post("/", async (req, res) => {
  try {
    const ownerName = cleanString(req.body.ownerName, 150);
    const phone = cleanString(req.body.phone, 20);
    const email = cleanString(req.body.email, 255);
    const showroomName = cleanString(req.body.showroomName, 200);
    const businessType = cleanString(req.body.businessType, 100);
    const address = cleanString(req.body.address, 2000);
    const district = cleanString(req.body.district, 100);
    const city = cleanString(req.body.city, 100);
    const businessDocumentUrl = cleanString(
      req.body.businessDocumentUrl,
      1000
    );

    if (
      !ownerName ||
      !phone ||
      !showroomName ||
      !address
    ) {
      return sendError(
        res,
        400,
        "Owner name, phone, showroom name and address are required."
      );
    }

    if (!validPhone(phone)) {
      return sendError(
        res,
        400,
        "Please provide a valid phone number."
      );
    }

    if (!validEmail(email)) {
      return sendError(
        res,
        400,
        "Please provide a valid email address."
      );
    }

    /*
     * Prevent multiple pending applications
     * using the same phone number.
     */
    const duplicate = await query(
      `
      SELECT id
      FROM showroom_applications
      WHERE phone = $1
        AND status = 'pending'
      LIMIT 1
      `,
      [phone]
    );

    if (duplicate.rowCount > 0) {
      return sendError(
        res,
        409,
        "An application with this phone number is already pending."
      );
    }

    const applicationCode = generateCode("KS-APP");

    const result = await query(
      `
      INSERT INTO showroom_applications (
        application_code,
        owner_name,
        phone,
        email,
        showroom_name,
        business_type,
        address,
        district,
        city,
        business_document_url,
        status
      )
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending')

      RETURNING
        id,
        application_code,
        status,
        created_at
      `,
      [
        applicationCode,
        ownerName,
        phone,
        email || null,
        showroomName,
        businessType || null,
        address,
        district || null,
        city || null,
        businessDocumentUrl || null
      ]
    );

    return res.status(201).json({
      success: true,
      message: "Showroom application submitted successfully.",
      application: result.rows[0]
    });

  } catch (error) {
    console.error("Showroom application error:", error);

    return sendError(
      res,
      500,
      "Unable to submit showroom application."
    );
  }
});


/*
=====================================================
GET /api/showroom-applications
Super Admin: list applications.
=====================================================
*/

router.get(
  "/",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "super_admin") {
      return sendError(
        res,
        403,
        "Only Super Admin can view showroom applications."
      );
    }

    try {
      const status = cleanString(req.query.status, 20);

      const allowedStatuses = [
        "pending",
        "approved",
        "rejected"
      ];

      if (status && !allowedStatuses.includes(status)) {
        return sendError(
          res,
          400,
          "Invalid application status."
        );
      }

      const result = await query(
        `
        SELECT
          id,
          application_code,
          owner_name,
          phone,
          email,
          showroom_name,
          business_type,
          address,
          district,
          city,
          business_document_url,
          status,
          reviewed_by,
          reviewed_at,
          rejection_reason,
          approved_showroom_id,
          created_at

        FROM showroom_applications

        WHERE ($1 = '' OR status = $1)

        ORDER BY created_at DESC

        LIMIT 200
        `,
        [status]
      );

      return res.status(200).json({
        success: true,
        total: result.rowCount,
        applications: result.rows
      });

    } catch (error) {
      console.error("Application list error:", error);

      return sendError(
        res,
        500,
        "Unable to load applications."
      );
    }
  }
);


/*
=====================================================
POST /api/showroom-applications/:id/approve
Super Admin approves an application.
Creates showroom, owner and membership.
=====================================================
*/

router.post(
  "/:id/approve",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "super_admin") {
      return sendError(
        res,
        403,
        "Only Super Admin can approve applications."
      );
    }

    const applicationId = req.params.id;

    if (
      typeof applicationId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(applicationId)
    ) {
      return sendError(
        res,
        400,
        "Invalid application ID."
      );
    }

    const adminUserId = req.user.userId;
    const client = await getAdminClient();

    try {
      await client.query("BEGIN");

      const applicationResult = await client.query(
        `
        SELECT *
        FROM showroom_applications
        WHERE id = $1
        FOR UPDATE
        `,
        [applicationId]
      );

      if (applicationResult.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          404,
          "Application not found."
        );
      }

      const application = applicationResult.rows[0];

      if (application.status !== "pending") {
        await client.query("ROLLBACK");

        return sendError(
          res,
          409,
          "This application has already been reviewed."
        );
      }

      /*
       * Generate unique identifiers.
       * Database UNIQUE constraints remain the final protection.
       */
      const showroomCode = generateCode("KS-SH");
      const ownerCode = generateCode("KS-OWN");

      const showroomResult = await client.query(
        `
        INSERT INTO showrooms (
          showroom_code,
          name,
          phone,
          email,
          address,
          district,
          city,
          business_type,
          status,
          subscription_status
        )
        VALUES (
          $1,$2,$3,$4,$5,$6,$7,$8,
          'active',
          'inactive'
        )
        RETURNING id, showroom_code, name
        `,
        [
          showroomCode,
          application.showroom_name,
          application.phone,
          application.email,
          application.address,
          application.district,
          application.city,
          application.business_type
        ]
      );

      const showroom = showroomResult.rows[0];

      const ownerResult = await client.query(
        `
        INSERT INTO users (
          user_code,
          showroom_id,
          account_type,
          full_name,
          phone,
          email,
          password_hash,
          must_change_password,
          status
        )
        VALUES (
          $1,$2,'owner',$3,$4,$5,
          NULL,
          TRUE,
          'active'
        )
        RETURNING
          id,
          user_code,
          full_name,
          account_type,
          showroom_id
        `,
        [
          ownerCode,
          showroom.id,
          application.owner_name,
          application.phone,
          application.email
        ]
      );

      const owner = ownerResult.rows[0];

      await client.query(
        `
        INSERT INTO showroom_memberships (
          showroom_id,
          user_id,
          role,
          status
        )
        VALUES ($1,$2,'owner','active')
        `,
        [
          showroom.id,
          owner.id
        ]
      );

      await client.query(
        `
        UPDATE showroom_applications
        SET
          status = 'approved',
          reviewed_by = $1,
          reviewed_at = NOW(),
          approved_showroom_id = $2,
          rejection_reason = NULL,
          updated_at = NOW()
        WHERE id = $3
        `,
        [
          adminUserId,
          showroom.id,
          application.id
        ]
      );

      await client.query(
        `
        INSERT INTO audit_logs (
          showroom_id,
          actor_user_id,
          action,
          entity_type,
          entity_id,
          new_data
        )
        VALUES (
          NULL,
          $1,
          'SHOWROOM_APPLICATION_APPROVED',
          'showroom_application',
          $2,
          jsonb_build_object(
            'showroom_id', $3,
            'owner_user_id', $4
          )
        )
        `,
        [
          adminUserId,
          application.id,
          showroom.id,
          owner.id
        ]
      );

      await client.query("COMMIT");

      return res.status(200).json({
        success: true,
        message: "Application approved and showroom created.",
        showroom: {
          id: showroom.id,
          code: showroom.showroom_code,
          name: showroom.name
        },
        owner: {
          id: owner.id,
          userId: owner.user_code,
          fullName: owner.full_name,
          role: owner.account_type
        },
        activationRequired: true
      });

    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {
        // Ignore rollback errors.
      }

      console.error("Application approval error:", error);

      return sendError(
        res,
        500,
        "Unable to approve showroom application."
      );

    } finally {
      client.release();
    }
  }
);


/*
=====================================================
POST /api/showroom-applications/:id/reject
Super Admin rejects an application.
=====================================================
*/

router.post(
  "/:id/reject",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "super_admin") {
      return sendError(
        res,
        403,
        "Only Super Admin can reject applications."
      );
    }

    const applicationId = req.params.id;
    const reason = cleanString(req.body.reason, 1000);

    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(applicationId)
    ) {
      return sendError(
        res,
        400,
        "Invalid application ID."
      );
    }

    if (!reason) {
      return sendError(
        res,
        400,
        "A rejection reason is required."
      );
    }

    const client = await getAdminClient();

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `
        UPDATE showroom_applications

        SET
          status = 'rejected',
          reviewed_by = $1,
          reviewed_at = NOW(),
          rejection_reason = $2,
          approved_showroom_id = NULL,
          updated_at = NOW()

        WHERE id = $3
          AND status = 'pending'

        RETURNING
          id,
          application_code,
          status,
          rejection_reason
        `,
        [
          req.user.userId,
          reason,
          applicationId
        ]
      );

      if (result.rowCount !== 1) {
        await client.query("ROLLBACK");

        return sendError(
          res,
          404,
          "Pending application not found."
        );
      }

      await client.query(
        `
        INSERT INTO audit_logs (
          showroom_id,
          actor_user_id,
          action,
          entity_type,
          entity_id,
          new_data
        )
        VALUES (
          NULL,
          $1,
          'SHOWROOM_APPLICATION_REJECTED',
          'showroom_application',
          $2,
          jsonb_build_object(
            'reason', $3
          )
        )
        `,
        [
          req.user.userId,
          applicationId,
          reason
        ]
      );

      await client.query("COMMIT");

      return res.status(200).json({
        success: true,
        message: "Application rejected.",
        application: result.rows[0]
      });

    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (_) {
        // Ignore rollback errors.
      }

      console.error("Application rejection error:", error);

      return sendError(
        res,
        500,
        "Unable to reject application."
      );

    } finally {
      client.release();
    }
  }
);

module.exports = router;
