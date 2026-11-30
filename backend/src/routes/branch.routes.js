
"use strict";

const express = require("express");

const { pool } = require("../config/database");
const {
  authenticateToken,
  authorizeRoles
} = require("../middleware/auth");

const { isValidText } = require("../utils/validation");

const router = express.Router();

// =====================================================
// GET ALL BRANCHES
// GET /api/branches
// =====================================================

router.get("/", authenticateToken, async (req, res) => {
  const { tenantId } = req.user;

  try {
    const result = await pool.query(
      `SELECT
        id,
        name,
        branch_code,
        phone,
        address,
        city,
        district,
        is_main,
        status,
        created_at
      FROM branches
      WHERE tenant_id = $1
      ORDER BY is_main DESC, created_at ASC`,
      [tenantId]
    );

    return res.status(200).json({
      success: true,
      message: "Branches retrieved successfully.",
      data: result.rows.map(branch => ({
        id: branch.id,
        name: branch.name,
        code: branch.branch_code,
        phone: branch.phone,
        address: branch.address,
        city: branch.city,
        district: branch.district,
        isMain: branch.is_main,
        status: branch.status,
        createdAt: branch.created_at
      }))
    });

  } catch (error) {
    console.error("Branch retrieval error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve branches."
    });
  }
});

// =====================================================
// CREATE BRANCH
// POST /api/branches
// OWNER ONLY
// =====================================================

router.post(
  "/",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;

    const {
      name,
      branchCode,
      phone,
      address,
      city,
      district
    } = req.body || {};

    if (!isValidText(name, 2, 180)) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid branch name."
      });
    }

    const code = String(branchCode || "")
      .trim()
      .toUpperCase();

    if (!/^[A-Z0-9-]{2,50}$/.test(code)) {
      return res.status(400).json({
        success: false,
        message: "Branch code must contain 2 to 50 letters, numbers or hyphens."
      });
    }

    if (
      phone !== undefined &&
      phone !== null &&
      (
        typeof phone !== "string" ||
        phone.trim().length < 7 ||
        phone.trim().length > 25
      )
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid branch phone number."
      });
    }

    for (const [field, value] of Object.entries({
      address,
      city,
      district
    })) {
      if (
        value !== undefined &&
        value !== null &&
        (
          typeof value !== "string" ||
          value.trim().length > (
            field === "address" ? 1000 : 100
          )
        )
      ) {
        return res.status(400).json({
          success: false,
          message: `Invalid ${field}.`
        });
      }
    }

    try {
      const result = await pool.query(
        `INSERT INTO branches (
          tenant_id,
          name,
          branch_code,
          phone,
          address,
          city,
          district,
          is_main,
          status
        )
        SELECT
          $1, $2, $3, $4, $5, $6, $7,
          FALSE, 'active'
        WHERE EXISTS (
          SELECT 1
          FROM tenants
          WHERE id = $1
            AND status = 'active'
        )
        RETURNING
          id,
          name,
          branch_code,
          phone,
          address,
          city,
          district,
          is_main,
          status`,
        [
          tenantId,
          name.trim(),
          code,
          phone ? phone.trim() : null,
          address ? address.trim() : null,
          city ? city.trim() : null,
          district ? district.trim() : null
        ]
      );

      if (result.rowCount === 0) {
        return res.status(403).json({
          success: false,
          message: "Active showroom not found."
        });
      }

      const branch = result.rows[0];

      return res.status(201).json({
        success: true,
        message: "Branch created successfully.",
        data: {
          id: branch.id,
          name: branch.name,
          code: branch.branch_code,
          phone: branch.phone,
          address: branch.address,
          city: branch.city,
          district: branch.district,
          isMain: branch.is_main,
          status: branch.status
        }
      });

    } catch (error) {
      console.error("Branch creation error:", error.message);

      if (error.code === "23505") {
        return res.status(409).json({
          success: false,
          message: "This branch code is already used."
        });
      }

      return res.status(500).json({
        success: false,
        message: "Unable to create branch."
      });
    }
  }
);

// =====================================================
// UPDATE BRANCH
// PATCH /api/branches/:id
// OWNER ONLY
// =====================================================

router.patch(
  "/:id",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;
    const { id } = req.params;
    const body = req.body || {};

    const allowedFields = [
      "name",
      "branchCode",
      "phone",
      "address",
      "city",
      "district",
      "status"
    ];

    const providedFields = Object.keys(body);

    if (
      providedFields.length === 0 ||
      providedFields.some(field => !allowedFields.includes(field))
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide valid branch fields."
      });
    }

    const updates = [];
    const values = [];

    if (Object.prototype.hasOwnProperty.call(body, "name")) {
      if (!isValidText(body.name, 2, 180)) {
        return res.status(400).json({
          success: false,
          message: "Invalid branch name."
        });
      }

      values.push(body.name.trim());
      updates.push(`name = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "branchCode")) {
      const code = String(body.branchCode || "")
        .trim()
        .toUpperCase();

      if (!/^[A-Z0-9-]{2,50}$/.test(code)) {
        return res.status(400).json({
          success: false,
          message: "Invalid branch code."
        });
      }

      values.push(code);
      updates.push(`branch_code = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "phone")) {
      if (
        body.phone !== null &&
        (
          typeof body.phone !== "string" ||
          body.phone.trim().length < 7 ||
          body.phone.trim().length > 25
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid branch phone number."
        });
      }

      values.push(body.phone ? body.phone.trim() : null);
      updates.push(`phone = $${values.length}`);
    }

    for (const field of ["address", "city", "district"]) {
      if (Object.prototype.hasOwnProperty.call(body, field)) {
        const maxLength = field === "address" ? 1000 : 100;

        if (
          body[field] !== null &&
          (
            typeof body[field] !== "string" ||
            body[field].trim().length > maxLength
          )
        ) {
          return res.status(400).json({
            success: false,
            message: `Invalid ${field}.`
          });
        }

        values.push(
          body[field] ? body[field].trim() : null
        );

        updates.push(`${field} = $${values.length}`);
      }
    }

    if (Object.prototype.hasOwnProperty.call(body, "status")) {
      if (!["active", "inactive"].includes(body.status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid branch status."
        });
      }

      values.push(body.status);
      updates.push(`status = $${values.length}`);
    }

    values.push(id);
    const idPosition = values.length;

    values.push(tenantId);
    const tenantPosition = values.length;

    try {
      const result = await pool.query(
        `UPDATE branches
         SET ${updates.join(", ")},
             updated_at = NOW()
         WHERE id = $${idPosition}
           AND tenant_id = $${tenantPosition}
         RETURNING
           id,
           name,
           branch_code,
           phone,
           address,
           city,
           district,
           is_main,
           status`,
        values
      );

      if (result.rowCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Branch not found in your showroom."
        });
      }

      const branch = result.rows[0];

      return res.status(200).json({
        success: true,
        message: "Branch updated successfully.",
        data: {
          id: branch.id,
          name: branch.name,
          code: branch.branch_code,
          phone: branch.phone,
          address: branch.address,
          city: branch.city,
          district: branch.district,
          isMain: branch.is_main,
          status: branch.status
        }
      });

    } catch (error) {
      console.error("Branch update error:", error.message);

      if (error.code === "23505") {
        return res.status(409).json({
          success: false,
          message: "This branch code is already used."
        });
      }

      return res.status(500).json({
        success: false,
        message: "Unable to update branch."
      });
    }
  }
);

module.exports = router;
