
"use strict";

const express = require("express");

const { pool } = require("../config/database");
const { authenticateToken, authorizeRoles } = require("../middleware/auth");

const { isValidText, normalizeEmail } = require("../utils/validation");

const router = express.Router();

// =====================================================
// GET SHOWROOM DETAILS
// GET /api/showroom
// =====================================================

router.get("/", authenticateToken, async (req, res) => {
  const { tenantId } = req.user;

  try {
    const result = await pool.query(
      `SELECT
        id,
        name,
        slug,
        logo_url,
        phone,
        email,
        address,
        business_type,
        status,
        timezone,
        created_at
      FROM tenants
      WHERE id = $1
      LIMIT 1`,
      [tenantId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        success: false,
        message: "Showroom not found."
      });
    }

    const showroom = result.rows[0];

    return res.status(200).json({
      success: true,
      message: "Showroom details retrieved successfully.",
      data: {
        id: showroom.id,
        name: showroom.name,
        slug: showroom.slug,
        logo: showroom.logo_url,
        phone: showroom.phone,
        email: showroom.email,
        address: showroom.address,
        businessType: showroom.business_type,
        status: showroom.status,
        timezone: showroom.timezone,
        createdAt: showroom.created_at
      }
    });

  } catch (error) {
    console.error("Showroom retrieval error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve showroom details."
    });
  }
});

// =====================================================
// UPDATE SHOWROOM DETAILS
// PATCH /api/showroom
// OWNER ONLY
// =====================================================

router.patch(
  "/",
  authenticateToken,
  authorizeRoles("owner"),
  async (req, res) => {
    const { tenantId } = req.user;
    const body = req.body || {};

    const allowedFields = [
      "name",
      "phone",
      "email",
      "logo",
      "address",
      "businessType"
    ];

    const providedFields = Object.keys(body);

    if (
      providedFields.length === 0 ||
      providedFields.some(field => !allowedFields.includes(field))
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide valid showroom fields."
      });
    }

    const updates = [];
    const values = [];

    if (Object.prototype.hasOwnProperty.call(body, "name")) {
      if (!isValidText(body.name, 2, 180)) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid showroom name."
        });
      }

      values.push(body.name.trim());
      updates.push(`name = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "phone")) {
      const phone = body.phone;

      if (
        phone !== null &&
        (
          typeof phone !== "string" ||
          phone.trim().length < 7 ||
          phone.trim().length > 25
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid showroom phone number."
        });
      }

      values.push(phone ? phone.trim() : null);
      updates.push(`phone = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "email")) {
      let email = null;

      if (body.email !== null && body.email !== "") {
        email = normalizeEmail(body.email);

        if (!email) {
          return res.status(400).json({
            success: false,
            message: "Please enter a valid showroom email."
          });
        }
      }

      values.push(email);
      updates.push(`email = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "logo")) {
      const logo = body.logo;

      if (
        logo !== null &&
        (
          typeof logo !== "string" ||
          logo.length > 2048 ||
          !/^https:\/\/[^\s]+$/i.test(logo)
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid HTTPS logo URL."
        });
      }

      values.push(logo);
      updates.push(`logo_url = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "address")) {
      if (
        body.address !== null &&
        (
          typeof body.address !== "string" ||
          body.address.trim().length > 1000
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid showroom address."
        });
      }

      values.push(
        body.address ? body.address.trim() : null
      );

      updates.push(`address = $${values.length}`);
    }

    if (Object.prototype.hasOwnProperty.call(body, "businessType")) {
      if (
        body.businessType !== null &&
        (
          typeof body.businessType !== "string" ||
          body.businessType.trim().length > 100
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid business type."
        });
      }

      values.push(
        body.businessType
          ? body.businessType.trim()
          : null
      );

      updates.push(`business_type = $${values.length}`);
    }

    values.push(tenantId);

    try {
      const result = await pool.query(
        `UPDATE tenants
         SET ${updates.join(", ")},
             updated_at = NOW()
         WHERE id = $${values.length}
           AND status = 'active'
         RETURNING
           id,
           name,
           slug,
           logo_url,
           phone,
           email,
           address,
           business_type,
           status`,
        values
      );

      if (result.rowCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Active showroom not found."
        });
      }

      const showroom = result.rows[0];

      return res.status(200).json({
        success: true,
        message: "Showroom updated successfully.",
        data: {
          id: showroom.id,
          name: showroom.name,
          slug: showroom.slug,
          logo: showroom.logo_url,
          phone: showroom.phone,
          email: showroom.email,
          address: showroom.address,
          businessType: showroom.business_type,
          status: showroom.status
        }
      });

    } catch (error) {
      console.error("Showroom update error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to update showroom details."
      });
    }
  }
);

module.exports = router;
