
"use strict";

const express = require("express");

const { query } = require("../config/database");
const {
  generateToken
} = require("../utils/token");

const {
  hashPassword,
  verifyPassword,
  validatePassword
} = require("../utils/password");

const {
  authenticateToken
} = require("../middleware/auth");

const router = express.Router();

const ALLOWED_ROLES = new Set([
  "super_admin",
  "owner",
  "staff",
  "customer"
]);

function sendError(res, statusCode, message, extra = {}) {
  return res.status(statusCode).json({
    success: false,
    message,
    ...extra
  });
}

function publicUser(user) {
  return {
    id: user.id,
    userId: user.user_code,
    fullName: user.full_name,
    phone: user.phone,
    email: user.email,
    role: user.account_type,
    showroomId: user.showroom_id,
    profileImageUrl: user.profile_image_url,
    mustChangePassword: user.must_change_password,
    status: user.status
  };
}

/*
=====================================================
POST /api/auth/login
Login using User ID and Password.
=====================================================
*/

router.post("/login", async (req, res) => {
  try {
    const userCode =
      typeof req.body.userId === "string"
        ? req.body.userId.trim()
        : "";

    const password =
      typeof req.body.password === "string"
        ? req.body.password
        : "";

    if (!userCode || !password) {
      return sendError(
        res,
        400,
        "User ID and password are required."
      );
    }

    if (userCode.length > 60 || password.length > 72) {
      return sendError(
        res,
        400,
        "Invalid login information."
      );
    }

    /*
     * Find account by generated User ID.
     * Password hash is never returned to the client.
     */
    const userResult = await query(
      `
      SELECT
        u.id,
        u.user_code,
        u.showroom_id,
        u.account_type,
        u.full_name,
        u.phone,
        u.email,
        u.password_hash,
        u.must_change_password,
        u.profile_image_url,
        u.status,

        m.id AS membership_id,
        m.status AS membership_status,

        s.status AS showroom_status

      FROM users u

      LEFT JOIN showroom_memberships m
        ON m.user_id = u.id
       AND m.showroom_id = u.showroom_id
       AND m.role = u.account_type

      LEFT JOIN showrooms s
        ON s.id = u.showroom_id

      WHERE u.user_code = $1

      LIMIT 1
      `,
      [userCode]
    );

    if (userResult.rowCount !== 1) {
      return sendError(
        res,
        401,
        "Invalid User ID or password."
      );
    }

    const user = userResult.rows[0];

    if (!ALLOWED_ROLES.has(user.account_type)) {
      return sendError(
        res,
        403,
        "This account type is not supported."
      );
    }

    if (user.status !== "active") {
      return sendError(
        res,
        403,
        "Your account is not active. Please contact the administrator."
      );
    }

    /*
     * An account without a password must complete
     * the separate activation process first.
     */
    if (!user.password_hash) {
      return sendError(
        res,
        403,
        "Password setup is required. Please complete account activation.",
        {
          code: "PASSWORD_SETUP_REQUIRED"
        }
      );
    }

    const passwordMatches = await verifyPassword(
      password,
      user.password_hash
    );

    if (!passwordMatches) {
      return sendError(
        res,
        401,
        "Invalid User ID or password."
      );
    }

    /*
     * Super Admin has no showroom membership.
     */
    if (user.account_type === "super_admin") {
      if (user.showroom_id !== null) {
        return sendError(
          res,
          403,
          "Invalid Super Admin account configuration."
        );
      }

      if (user.membership_id !== null) {
        return sendError(
          res,
          403,
          "Invalid Super Admin membership configuration."
        );
      }
    } else {
      /*
       * Every showroom user must have an active
       * membership and an active showroom.
       */
      if (
        !user.showroom_id ||
        !user.membership_id ||
        user.membership_status !== "active"
      ) {
        return sendError(
          res,
          403,
          "Your showroom membership is inactive or unavailable."
        );
      }

      if (user.showroom_status !== "active") {
        return sendError(
          res,
          403,
          "This showroom is not currently active."
        );
      }
    }

    /*
     * Update last login time.
     */
    await query(
      `
      UPDATE users
      SET last_login_at = NOW()
      WHERE id = $1
        AND status = 'active'
      `,
      [user.id]
    );

    const token = generateToken({
      userId: String(user.id),
      role: user.account_type,
      tenantId: user.showroom_id
        ? String(user.showroom_id)
        : null,
      membershipId: user.membership_id
        ? String(user.membership_id)
        : null
    });

    return res.status(200).json({
      success: true,
      message: "Login successful.",
      token,
      tokenType: "Bearer",
      user: publicUser(user)
    });

  } catch (error) {
    console.error("Login error:", error);

    return sendError(
      res,
      500,
      "Unable to complete login."
    );
  }
});


/*
=====================================================
GET /api/auth/me
Get current authenticated account information.
=====================================================
*/

router.get("/me", authenticateToken, async (req, res) => {
  try {
    const result = await query(
      `
      SELECT
        id,
        user_code,
        showroom_id,
        account_type,
        full_name,
        phone,
        email,
        must_change_password,
        profile_image_url,
        status,
        last_login_at,
        created_at

      FROM users

      WHERE id = $1
        AND status = 'active'

      LIMIT 1
      `,
      [req.user.userId]
    );

    if (result.rowCount !== 1) {
      return sendError(
        res,
        404,
        "Account not found."
      );
    }

    const user = result.rows[0];

    return res.status(200).json({
      success: true,
      user: {
        ...publicUser(user),
        lastLoginAt: user.last_login_at,
        createdAt: user.created_at
      }
    });

  } catch (error) {
    console.error("Get account error:", error);

    return sendError(
      res,
      500,
      "Unable to load account information."
    );
  }
});


/*
=====================================================
POST /api/auth/change-password
Change password for an authenticated account.
=====================================================
*/

router.post(
  "/change-password",
  authenticateToken,
  async (req, res) => {
    try {
      const currentPassword =
        typeof req.body.currentPassword === "string"
          ? req.body.currentPassword
          : "";

      const newPassword =
        typeof req.body.newPassword === "string"
          ? req.body.newPassword
          : "";

      if (!currentPassword || !newPassword) {
        return sendError(
          res,
          400,
          "Current password and new password are required."
        );
      }

      try {
        validatePassword(newPassword);
      } catch (validationError) {
        return sendError(
          res,
          400,
          validationError.message
        );
      }

      if (currentPassword === newPassword) {
        return sendError(
          res,
          400,
          "New password must be different from the current password."
        );
      }

      const userResult = await query(
        `
        SELECT
          id,
          password_hash,
          status

        FROM users

        WHERE id = $1

        LIMIT 1
        `,
        [req.user.userId]
      );

      if (userResult.rowCount !== 1) {
        return sendError(
          res,
          404,
          "Account not found."
        );
      }

      const user = userResult.rows[0];

      if (user.status !== "active") {
        return sendError(
          res,
          403,
          "Your account is not active."
        );
      }

      if (!user.password_hash) {
        return sendError(
          res,
          403,
          "Account activation is required before changing the password."
        );
      }

      const passwordMatches = await verifyPassword(
        currentPassword,
        user.password_hash
      );

      if (!passwordMatches) {
        return sendError(
          res,
          401,
          "Current password is incorrect."
        );
      }

      const newPasswordHash = await hashPassword(
        newPassword
      );

      const updateResult = await query(
        `
        UPDATE users

        SET
          password_hash = $1,
          must_change_password = FALSE,
          updated_at = NOW()

        WHERE id = $2
          AND status = 'active'

        RETURNING id
        `,
        [newPasswordHash, user.id]
      );

      if (updateResult.rowCount !== 1) {
        return sendError(
          res,
          409,
          "Password could not be updated."
        );
      }

      return res.status(200).json({
        success: true,
        message: "Password changed successfully."
      });

    } catch (error) {
      console.error("Change password error:", error);

      return sendError(
        res,
        500,
        "Unable to change password."
      );
    }
  }
);

module.exports = router;
