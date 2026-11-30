
"use strict";

const express = require("express");

const { pool } = require("../config/database");
const { hashPassword } = require("../utils/password");
const { generateToken } = require("../utils/token");

const {
  normalizeBangladeshPhone,
  normalizeEmail,
  isValidPassword,
  isValidSlug,
  isValidText
} = require("../utils/validation");

const router = express.Router();

// ============================================
// OWNER REGISTRATION
// POST /api/auth/register
// ============================================

router.post("/register", async (req, res) => {
  const {
    fullName,
    phone,
    email,
    password,
    showroomName,
    showroomSlug,
    address
  } = req.body || {};

  // Validate owner's name
  if (!isValidText(fullName, 2, 180)) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid full name."
    });
  }

  // Validate phone
  const normalizedPhone = normalizeBangladeshPhone(phone);

  if (!normalizedPhone) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid Bangladeshi mobile number."
    });
  }

  // Validate email if provided
  let normalizedEmail = null;

  if (email !== undefined && email !== null && email !== "") {
    normalizedEmail = normalizeEmail(email);

    if (!normalizedEmail) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid email address."
      });
    }
  }

  // Validate password
  if (!isValidPassword(password)) {
    return res.status(400).json({
      success: false,
      message: "Password must contain 8 to 72 characters."
    });
  }

  // Validate showroom name
  if (!isValidText(showroomName, 2, 180)) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid showroom name."
    });
  }

  // Validate showroom slug
  const slug = String(showroomSlug || "").trim().toLowerCase();

  if (!isValidSlug(slug)) {
    return res.status(400).json({
      success: false,
      message: "Showroom URL must contain 3 to 100 lowercase letters, numbers or hyphens."
    });
  }

  // Validate address if provided
  if (
    address !== undefined &&
    address !== null &&
    (
      typeof address !== "string" ||
      address.trim().length > 1000
    )
  ) {
    return res.status(400).json({
      success: false,
      message: "Invalid showroom address."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    // Check existing phone
    const existingPhone = await client.query(
      `SELECT id FROM users WHERE phone = $1 LIMIT 1`,
      [normalizedPhone]
    );

    if (existingPhone.rowCount > 0) {
      await client.query("ROLLBACK");

      return res.status(409).json({
        success: false,
        message: "This mobile number is already registered."
      });
    }

    // Check existing showroom URL
    const existingSlug = await client.query(
      `SELECT id FROM tenants WHERE slug = $1 LIMIT 1`,
      [slug]
    );

    if (existingSlug.rowCount > 0) {
      await client.query("ROLLBACK");

      return res.status(409).json({
        success: false,
        message: "This showroom URL is already taken."
      });
    }

    // Hash password
    const passwordHash = await hashPassword(password);

    // Create showroom tenant
    const tenantResult = await client.query(
      `INSERT INTO tenants (
        name,
        slug,
        address,
        status
      )
      VALUES ($1, $2, $3, 'active')
      RETURNING id, name, slug, status`,
      [
        showroomName.trim(),
        slug,
        address ? address.trim() : null
      ]
    );

    const tenant = tenantResult.rows[0];

    // Create owner account
    const userResult = await client.query(
      `INSERT INTO users (
        full_name,
        phone,
        email,
        password_hash,
        status
      )
      VALUES ($1, $2, $3, $4, 'active')
      RETURNING id, full_name, phone, email, status`,
      [
        fullName.trim(),
        normalizedPhone,
        normalizedEmail,
        passwordHash
      ]
    );

    const user = userResult.rows[0];

    // Give owner membership in the showroom
    await client.query(
      `INSERT INTO tenant_memberships (
        tenant_id,
        user_id,
        role,
        status,
        joined_at
      )
      VALUES ($1, $2, 'owner', 'active', NOW())`,
      [
        tenant.id,
        user.id
      ]
    );

    // Create the main showroom branch
    const branchResult = await client.query(
      `INSERT INTO branches (
        tenant_id,
        name,
        branch_code,
        is_main,
        status
      )
      VALUES ($1, $2, 'MAIN', TRUE, 'active')
      RETURNING id, name, branch_code`,
      [
        tenant.id,
        showroomName.trim()
      ]
    );

    const branch = branchResult.rows[0];

    // Commit all registration data
    await client.query("COMMIT");

    // Generate owner access token
    const token = generateToken({
      userId: user.id,
      role: "owner",
      tenantId: tenant.id
    });

    return res.status(201).json({
      success: true,
      message: "Showroom owner registered successfully.",
      data: {
        user: {
          id: user.id,
          fullName: user.full_name,
          phone: user.phone,
          email: user.email,
          role: "owner"
        },
        showroom: {
          id: tenant.id,
          name: tenant.name,
          slug: tenant.slug,
          status: tenant.status
        },
        branch: {
          id: branch.id,
          name: branch.name,
          code: branch.branch_code
        },
        token
      }
    });

  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});

    console.error("Owner registration error:", error);

    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "This phone number, email or showroom URL is already registered."
      });
    }

    return res.status(500).json({
      success: false,
      message: "Registration failed. Please try again later."
    });

  } finally {
    client.release();
  }
});

module.exports = router;
