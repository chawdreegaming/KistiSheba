
"use strict";

const express = require("express");

const { pool } = require("../config/database");

const {
  authenticateToken,
  authorizeRoles
} = require("../middleware/auth");

const { hashPassword } = require("../utils/password");

const {
  normalizeBangladeshPhone,
  isValidPassword,
  isValidText
} = require("../utils/validation");

const router = express.Router();

const ALLOWED_STAFF_ROLES = [
  "manager",
  "accountant",
  "sales_staff",
  "collector",
  "viewer"
];

// =====================================================
// GET STAFF LIST
// GET /api/staff
// OWNER ONLY
// =====================================================

router.get(
  "/",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;

    try {
      const result = await pool.query(
        `SELECT
          u.id,
          u.full_name,
          u.phone,
          u.email,
          u.status AS user_status,
          tm.role,
          tm.status AS membership_status,
          tm.joined_at,
          tm.created_at
        FROM tenant_memberships tm
        INNER JOIN users u
          ON u.id = tm.user_id
        WHERE tm.tenant_id = $1
          AND tm.role <> 'owner'
        ORDER BY tm.created_at DESC`,
        [tenantId]
      );

      return res.status(200).json({
        success: true,
        message: "Staff list retrieved successfully.",
        data: result.rows.map(staff => ({
          id: staff.id,
          fullName: staff.full_name,
          phone: staff.phone,
          email: staff.email,
          role: staff.role,
          accountStatus: staff.user_status,
          membershipStatus: staff.membership_status,
          joinedAt: staff.joined_at,
          createdAt: staff.created_at
        }))
      });

    } catch (error) {
      console.error("Staff list error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to retrieve staff list."
      });
    }
  }
);

// =====================================================
// CREATE STAFF
// POST /api/staff
// OWNER ONLY
// =====================================================

router.post(
  "/",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;

    const {
      fullName,
      phone,
      email,
      password,
      role
    } = req.body || {};

    if (!isValidText(fullName, 2, 180)) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid staff name."
      });
    }

    const normalizedPhone = normalizeBangladeshPhone(phone);

    if (!normalizedPhone) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid Bangladeshi mobile number."
      });
    }

    if (!isValidPassword(password)) {
      return res.status(400).json({
        success: false,
        message: "Temporary password must contain 8 to 72 characters."
      });
    }

    if (!ALLOWED_STAFF_ROLES.includes(role)) {
      return res.status(400).json({
        success: false,
        message: "Invalid staff role."
      });
    }

    let normalizedEmail = null;

    if (email !== undefined && email !== null && email !== "") {
      if (typeof email !== "string") {
        return res.status(400).json({
          success: false,
          message: "Invalid email address."
        });
      }

      const value = email.trim().toLowerCase();

      const emailPattern =
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

      if (!emailPattern.test(value) || value.length > 255) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid email address."
        });
      }

      normalizedEmail = value;
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      // Verify showroom is active.
      const tenantResult = await client.query(
        `SELECT id
         FROM tenants
         WHERE id = $1
           AND status = 'active'
         FOR UPDATE`,
        [tenantId]
      );

      if (tenantResult.rowCount === 0) {
        await client.query("ROLLBACK");

        return res.status(403).json({
          success: false,
          message: "Active showroom not found."
        });
      }

      // Check whether phone already exists.
      const existingUser = await client.query(
        `SELECT id
         FROM users
         WHERE phone = $1
         LIMIT 1`,
        [normalizedPhone]
      );

      if (existingUser.rowCount > 0) {
        await client.query("ROLLBACK");

        return res.status(409).json({
          success: false,
          message: "This mobile number is already registered."
        });
      }

      // Hash temporary password.
      const passwordHash = await hashPassword(password);

      // Create staff user.
      const userResult = await client.query(
        `INSERT INTO users (
          full_name,
          phone,
          email,
          password_hash,
          status
        )
        VALUES ($1, $2, $3, $4, 'active')
        RETURNING
          id,
          full_name,
          phone,
          email,
          status`,
        [
          fullName.trim(),
          normalizedPhone,
          normalizedEmail,
          passwordHash
        ]
      );

      const user = userResult.rows[0];

      // Assign staff membership to current showroom.
      await client.query(
        `INSERT INTO tenant_memberships (
          tenant_id,
          user_id,
          role,
          status,
          joined_at
        )
        VALUES ($1, $2, $3, 'active', NOW())`,
        [
          tenantId,
          user.id,
          role
        ]
      );

      await client.query("COMMIT");

      return res.status(201).json({
        success: true,
        message: "Staff account created successfully.",
        data: {
          id: user.id,
          fullName: user.full_name,
          phone: user.phone,
          email: user.email,
          role,
          status: user.status
        }
      });

    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});

      console.error("Staff creation error:", error.message);

      if (error.code === "23505") {
        return res.status(409).json({
          success: false,
          message: "This mobile number or email is already registered."
        });
      }

      return res.status(500).json({
        success: false,
        message: "Unable to create staff account."
      });

    } finally {
      client.release();
    }
  }
);

// =====================================================
// UPDATE STAFF ROLE
// PATCH /api/staff/:id/role
// OWNER ONLY
// =====================================================

router.patch(
  "/:id/role",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;
    const { id } = req.params;
    const { role } = req.body || {};

    if (!ALLOWED_STAFF_ROLES.includes(role)) {
      return res.status(400).json({
        success: false,
        message: "Invalid staff role."
      });
    }

    try {
      const result = await pool.query(
        `UPDATE tenant_memberships
         SET role = $1,
             updated_at = NOW()
         WHERE user_id = $2
           AND tenant_id = $3
           AND status <> 'removed'
           AND role <> 'owner'
         RETURNING user_id, role, status`,
        [role, id, tenantId]
      );

      if (result.rowCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Staff member not found."
        });
      }

      return res.status(200).json({
        success: true,
        message: "Staff role updated successfully.",
        data: {
          userId: result.rows[0].user_id,
          role: result.rows[0].role,
          membershipStatus: result.rows[0].status
        }
      });

    } catch (error) {
      console.error("Staff role update error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to update staff role."
      });
    }
  }
);

// =====================================================
// UPDATE STAFF ACCESS
// PATCH /api/staff/:id/status
// OWNER ONLY
// =====================================================

router.patch(
  "/:id/status",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;
    const { id } = req.params;
    const { status } = req.body || {};

    if (!["active", "suspended", "removed"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Invalid staff membership status."
      });
    }

    try {
      const result = await pool.query(
        `UPDATE tenant_memberships
         SET status = $1,
             updated_at = NOW()
         WHERE user_id = $2
           AND tenant_id = $3
           AND role <> 'owner'
         RETURNING user_id, role, status`,
        [status, id, tenantId]
      );

      if (result.rowCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Staff member not found."
        });
      }

      return res.status(200).json({
        success: true,
        message: "Staff access updated successfully.",
        data: {
          userId: result.rows[0].user_id,
          role: result.rows[0].role,
          membershipStatus: result.rows[0].status
        }
      });

    } catch (error) {
      console.error("Staff status update error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to update staff access."
      });
    }
  }
);

module.exports = router;
