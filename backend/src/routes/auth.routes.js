
"use strict";

const express = require("express");

const { pool } = require("../config/database");
const {
  hashPassword,
  verifyPassword
} = require("../utils/password");

const { generateToken } = require("../utils/token");

const {
  normalizeBangladeshPhone,
  normalizeEmail,
  isValidPassword,
  isValidSlug,
  isValidText
} = require("../utils/validation");

const router = express.Router();

// =====================================================
// OWNER REGISTRATION
// POST /api/auth/register
// =====================================================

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

  if (!isValidText(fullName, 2, 180)) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid full name."
    });
  }

  const normalizedPhone = normalizeBangladeshPhone(phone);

  if (!normalizedPhone) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid Bangladeshi mobile number."
    });
  }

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

  if (!isValidPassword(password)) {
    return res.status(400).json({
      success: false,
      message: "Password must contain 8 to 72 characters."
    });
  }

  if (!isValidText(showroomName, 2, 180)) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid showroom name."
    });
  }

  const slug = String(showroomSlug || "").trim().toLowerCase();

  if (!isValidSlug(slug)) {
    return res.status(400).json({
      success: false,
      message: "Invalid showroom URL."
    });
  }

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

    const existingPhone = await client.query(
      "SELECT id FROM users WHERE phone = $1 LIMIT 1",
      [normalizedPhone]
    );

    if (existingPhone.rowCount > 0) {
      await client.query("ROLLBACK");

      return res.status(409).json({
        success: false,
        message: "This mobile number is already registered."
      });
    }

    const existingSlug = await client.query(
      "SELECT id FROM tenants WHERE slug = $1 LIMIT 1",
      [slug]
    );

    if (existingSlug.rowCount > 0) {
      await client.query("ROLLBACK");

      return res.status(409).json({
        success: false,
        message: "This showroom URL is already taken."
      });
    }

    const passwordHash = await hashPassword(password);

    const tenantResult = await client.query(
      `INSERT INTO tenants (
        name, slug, address, status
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

    const userResult = await client.query(
      `INSERT INTO users (
        full_name, phone, email, password_hash, status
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

    await client.query(
      `INSERT INTO tenant_memberships (
        tenant_id, user_id, role, status, joined_at
      )
      VALUES ($1, $2, 'owner', 'active', NOW())`,
      [tenant.id, user.id]
    );

    const branchResult = await client.query(
      `INSERT INTO branches (
        tenant_id, name, branch_code, is_main, status
      )
      VALUES ($1, $2, 'MAIN', TRUE, 'active')
      RETURNING id, name, branch_code`,
      [tenant.id, showroomName.trim()]
    );

    const branch = branchResult.rows[0];

    await client.query("COMMIT");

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

    console.error("Registration error:", error.message);

    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "Phone number, email or showroom URL already exists."
      });
    }

    return res.status(500).json({
      success: false,
      message: "Registration failed. Please try again."
    });

  } finally {
    client.release();
  }
});

// =====================================================
// OWNER LOGIN
// POST /api/auth/login
// =====================================================

router.post("/login", async (req, res) => {
  const {
    phone,
    password,
    showroomSlug
  } = req.body || {};

  const normalizedPhone = normalizeBangladeshPhone(phone);

  if (!normalizedPhone || !isValidPassword(password)) {
    return res.status(400).json({
      success: false,
      message: "Please enter a valid mobile number and password."
    });
  }

  const client = await pool.connect();

  try {
    const userResult = await client.query(
      `SELECT
        id,
        full_name,
        phone,
        email,
        password_hash,
        status
      FROM users
      WHERE phone = $1
      LIMIT 1`,
      [normalizedPhone]
    );

    if (userResult.rowCount === 0) {
      return res.status(401).json({
        success: false,
        message: "Invalid mobile number or password."
      });
    }

    const user = userResult.rows[0];

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "This account is not active."
      });
    }

    const passwordMatches = await verifyPassword(
      password,
      user.password_hash
    );

    if (!passwordMatches) {
      return res.status(401).json({
        success: false,
        message: "Invalid mobile number or password."
      });
    }

    const membershipsResult = await client.query(
      `SELECT
        tm.tenant_id,
        tm.role,
        tm.status AS membership_status,
        t.name AS showroom_name,
        t.slug AS showroom_slug,
        t.status AS showroom_status
      FROM tenant_memberships tm
      INNER JOIN tenants t
        ON t.id = tm.tenant_id
      WHERE tm.user_id = $1
        AND tm.status = 'active'
        AND t.status = 'active'
      ORDER BY tm.created_at ASC`,
      [user.id]
    );

    const memberships = membershipsResult.rows;

    if (memberships.length === 0) {
      return res.status(403).json({
        success: false,
        message: "No active showroom membership found."
      });
    }

    let selectedMembership = null;

    if (showroomSlug) {
      selectedMembership = memberships.find(
        item => item.showroom_slug === String(showroomSlug).trim().toLowerCase()
      );

      if (!selectedMembership) {
        return res.status(403).json({
          success: false,
          message: "You do not have access to this showroom."
        });
      }
    } else if (memberships.length === 1) {
      selectedMembership = memberships[0];
    } else {
      return res.status(409).json({
        success: false,
        message: "Please select a showroom.",
        data: {
          showrooms: memberships.map(item => ({
            name: item.showroom_name,
            slug: item.showroom_slug,
            role: item.role
          }))
        }
      });
    }

    await client.query(
      `UPDATE users
       SET last_login_at = NOW(),
           updated_at = NOW()
       WHERE id = $1`,
      [user.id]
    );

    const token = generateToken({
      userId: user.id,
      role: selectedMembership.role,
      tenantId: selectedMembership.tenant_id
    });

    return res.status(200).json({
      success: true,
      message: "Login successful.",
      data: {
        user: {
          id: user.id,
          fullName: user.full_name,
          phone: user.phone,
          email: user.email,
          role: selectedMembership.role
        },
        showroom: {
          id: selectedMembership.tenant_id,
          name: selectedMembership.showroom_name,
          slug: selectedMembership.showroom_slug
        },
        token
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Login failed. Please try again later."
    });

  } finally {
    client.release();
  }
});

module.exports = router;
