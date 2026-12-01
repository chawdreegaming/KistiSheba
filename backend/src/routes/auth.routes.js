
"use strict";

const express = require("express");
const rateLimit = require("express-rate-limit");

const {
  query,
  adminQuery,
  getClient,
  getAdminClient
} = require("../config/database");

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

const {
  verifyAndConsumeTemporaryPassword
} = require("../services/temporary-password.service");

const {
  withTenantTransaction
} = require("../database/tenant-transaction");

const router = express.Router();

const ALLOWED_ROLES = new Set([
  "super_admin",
  "owner",
  "staff",
  "customer"
]);

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many login attempts. Please try again later."
  }
});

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

function normalizeUser(user) {
  return {
    id: String(user.id),
    user_code: user.user_code,
    showroom_id: user.showroom_id
      ? String(user.showroom_id)
      : null,
    account_type: user.account_type,
    full_name: user.full_name,
    phone: user.phone,
    email: user.email,
    password_hash: user.password_hash,
    must_change_password: user.must_change_password,
    auth_version: Number(user.auth_version || 1),
    profile_image_url: user.profile_image_url,
    status: user.status,
    membership_id: user.membership_id
      ? String(user.membership_id)
      : null,
    membership_status: user.membership_status || null,
    showroom_status: user.showroom_status || null
  };
}

/*
=====================================================
LOAD ACCOUNT FOR LOGIN
=====================================================
*/

async function findAccountForLogin(userCode) {
  const sql = `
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
      u.auth_version,
      u.profile_image_url,
      u.status,

      m.id AS membership_id,
      m.status AS membership_status,

      s.status AS showroom_status

    FROM public.users u

    LEFT JOIN public.showroom_memberships m
      ON m.user_id = u.id
     AND m.showroom_id = u.showroom_id
     AND m.role = u.account_type

    LEFT JOIN public.showrooms s
      ON s.id = u.showroom_id

    WHERE u.user_code = $1

    LIMIT 1
  `;

  // Login lookup uses the application DB connection.
  // This query must be permitted by the final users RLS
  // design. Do not run migrations until this is audited.
  const result = await query(sql, [userCode]);

  if (result.rowCount !== 1) {
    return null;
  }

  return normalizeUser(result.rows[0]);
}

/*
=====================================================
CHECK ACCOUNT AND SHOWROOM STATUS
=====================================================
*/

function validateLoginAccount(user) {
  if (!ALLOWED_ROLES.has(user.account_type)) {
    return {
      success: false,
      statusCode: 403,
      message: "This account type is not supported."
    };
  }

  if (user.status !== "active") {
    return {
      success: false,
      statusCode: 403,
      message:
        "Your account is not active. Please contact the administrator."
    };
  }

  if (user.account_type === "super_admin") {
    if (
      user.showroom_id !== null ||
      user.membership_id !== null
    ) {
      return {
        success: false,
        statusCode: 403,
        message: "Invalid Super Admin account configuration."
      };
    }

    return { success: true };
  }

  if (
    !user.showroom_id ||
    !user.membership_id ||
    user.membership_status !== "active"
  ) {
    return {
      success: false,
      statusCode: 403,
      message:
        "Your showroom membership is inactive or unavailable."
    };
  }

  if (user.showroom_status !== "active") {
    return {
      success: false,
      statusCode: 403,
      message:
        "This showroom is not currently active."
    };
  }

  return { success: true };
}

/*
=====================================================
VERIFY NORMAL OR TEMPORARY PASSWORD
=====================================================
*/

async function verifyLoginPassword(user, password) {
  // First try the existing permanent password.
  if (user.password_hash) {
    const matches = await verifyPassword(
      password,
      user.password_hash
    );

    if (matches) {
      return {
        success: true,
        temporary: false
      };
    }
  }

  // No temporary password flow for Super Admin.
  if (
    user.account_type === "super_admin" ||
    !user.showroom_id
  ) {
    return {
      success: false
    };
  }

  // Temporary password verification consumes the
  // record and updates password_hash transactionally.
  const result = await withTenantTransaction(
    {
      user: {
        userId: user.id,
        tenantId: user.showroom_id,
        role: user.account_type
      }
    },
    async (client) => {
      return verifyAndConsumeTemporaryPassword({
        client,
        userId: user.id,
        showroomId: user.showroom_id,
        temporaryPassword: password
      });
    }
  );

  if (!result.success) {
    return {
      success: false,
      reason: result.reason
    };
  }

  return {
    success: true,
    temporary: true
  };
}

/*
=====================================================
UPDATE LAST LOGIN
=====================================================
*/

async function updateLastLogin(user) {
  if (user.account_type === "super_admin") {
    await adminQuery(
      `
      UPDATE public.users
      SET last_login_at = NOW()
      WHERE id = $1
        AND account_type = 'super_admin'
        AND status = 'active'
      `,
      [user.id]
    );

    return;
  }

  await withTenantTransaction(
    {
      user: {
        userId: user.id,
        tenantId: user.showroom_id,
        role: user.account_type
      }
    },
    async (client) => {
      await client.query(
        `
        UPDATE public.users
        SET last_login_at = NOW()
        WHERE id = $1
          AND showroom_id = $2
          AND status = 'active'
        `,
        [
          user.id,
          user.showroom_id
        ]
      );
    }
  );
}

/*
=====================================================
POST /api/auth/login
Login using User ID and Password.
=====================================================
*/

router.post("/login", loginLimiter, async (req, res) => {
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

    if (
      userCode.length > 60 ||
      Buffer.byteLength(password, "utf8") > 72
    ) {
      return sendError(
        res,
        400,
        "Invalid login information."
      );
    }

    const user = await findAccountForLogin(userCode);

    if (!user) {
      return sendError(
        res,
        401,
        "Invalid User ID or password."
      );
    }

    const accountCheck = validateLoginAccount(user);

    if (!accountCheck.success) {
      return sendError(
        res,
        accountCheck.statusCode,
        accountCheck.message
      );
    }

    const passwordCheck = await verifyLoginPassword(
      user,
      password
    );

    if (!passwordCheck.success) {
      return sendError(
        res,
        401,
        "Invalid User ID or password."
      );
    }

    // Refresh account information after a temporary
    // password has been consumed.
    const refreshedUser = await findAccountForLogin(
      user.user_code
    );

    if (!refreshedUser) {
      return sendError(
        res,
        401,
        "Account could not be verified."
      );
    }

    const refreshedCheck =
      validateLoginAccount(refreshedUser);

    if (!refreshedCheck.success) {
      return sendError(
        res,
        refreshedCheck.statusCode,
        refreshedCheck.message
      );
    }

    await updateLastLogin(refreshedUser);

    const token = generateToken({
      userId: refreshedUser.id,
      role: refreshedUser.account_type,
      tenantId: refreshedUser.showroom_id,
      membershipId: refreshedUser.membership_id,
      authVersion: refreshedUser.auth_version
    });

    return res.status(200).json({
      success: true,
      message: "Login successful.",
      token,
      tokenType: "Bearer",
      user: publicUser(refreshedUser),
      passwordChangeRequired:
        refreshedUser.must_change_password === true
    });

  } catch (error) {
    console.error("Login error:", error.message);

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

router.get(
  "/me",
  authenticateToken,
  async (req, res) => {
    try {
      let result;

      if (req.user.role === "super_admin") {
        result = await adminQuery(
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
            auth_version,
            profile_image_url,
            status,
            last_login_at,
            created_at

          FROM public.users

          WHERE id = $1
            AND account_type = 'super_admin'
            AND status = 'active'

          LIMIT 1
          `,
          [req.user.userId]
        );
      } else {
        result = await withTenantTransaction(
          req,
          async (client) => {
            return client.query(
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
                auth_version,
                profile_image_url,
                status,
                last_login_at,
                created_at

              FROM public.users

              WHERE id = $1
                AND showroom_id = $2
                AND status = 'active'

              LIMIT 1
              `,
              [
                req.user.userId,
                req.user.tenantId
              ]
            );
          }
        );
      }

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
      console.error("Get account error:", error.message);

      return sendError(
        res,
        500,
        "Unable to load account information."
      );
    }
  }
);

/*
=====================================================
POST /api/auth/change-password
Change password using the current password.
=====================================================
*/

router.post(
  "/change-password",
  authenticateToken,
  async (req, res) => {
    let client;
    let transactionStarted = false;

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

      if (req.user.role === "super_admin") {
        client = await getAdminClient();
      } else {
        client = await getClient();
      }

      await client.query("BEGIN");
      transactionStarted = true;

      if (req.user.role !== "super_admin") {
        // A tenant context must be installed before
        // querying tenant-protected account data.
        const { createSignedContext } =
          require("../database/tenant-transaction-internal");

        const context = createSignedContext(
          req.user.userId,
          req.user.tenantId,
          req.user.role
        );

        await client.query(
          `
          SELECT
            set_config('app.current_user_id', $1, true),
            set_config('app.current_showroom_id', $2, true),
            set_config('app.current_role', $3, true),
            set_config('app.context_expires_at', $4, true),
            set_config('app.context_signature', $5, true)
          `,
          [
            req.user.userId,
            req.user.tenantId,
            req.user.role,
            context.expiresAt,
            context.signature
          ]
        );
      }

      const userResult = await client.query(
        `
        SELECT
          id,
          showroom_id,
          password_hash,
          status,
          auth_version

        FROM public.users

        WHERE id = $1
          AND (
            $2::uuid IS NULL
            OR showroom_id = $2
          )

        FOR UPDATE
        `,
        [
          req.user.userId,
          req.user.tenantId
        ]
      );

      if (userResult.rowCount !== 1) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return sendError(
          res,
          404,
          "Account not found."
        );
      }

      const user = userResult.rows[0];

      if (user.status !== "active") {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return sendError(
          res,
          403,
          "Your account is not active."
        );
      }

      if (!user.password_hash) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return sendError(
          res,
          403,
          "A temporary password is required before changing your password."
        );
      }

      const passwordMatches = await verifyPassword(
        currentPassword,
        user.password_hash
      );

      if (!passwordMatches) {
        await client.query("ROLLBACK");
        transactionStarted = false;

        return sendError(
          res,
          401,
          "Current password is incorrect."
        );
      }

      const newPasswordHash = await hashPassword(
        newPassword
      );

      await client.query(
        `
        UPDATE public.users

        SET
          password_hash = $1,
          must_change_password = FALSE,
          auth_version = COALESCE(auth_version, 1) + 1,
          updated_at = NOW()

        WHERE id = $2
          AND (
            $3::uuid IS NULL
            OR showroom_id = $3
          )
          AND status = 'active'
        `,
        [
          newPasswordHash,
          req.user.userId,
          req.user.tenantId
        ]
      );

      // Revoke any remaining active temporary passwords.
      await client.query(
        `
        UPDATE public.temporary_password_resets

        SET
          status = 'revoked',
          revoked_at = NOW()

        WHERE user_id = $1
          AND showroom_id = $2
          AND status = 'active'
        `,
        [
          req.user.userId,
          user.showroom_id
        ]
      );

      await client.query("COMMIT");
      transactionStarted = false;

      return res.status(200).json({
        success: true,
        message:
          "Password changed successfully. Please log in again."
      });

    } catch (error) {
      if (client && transactionStarted) {
        try {
          await client.query("ROLLBACK");
        } catch (rollbackError) {
          console.error(
            "Password transaction rollback failed:",
            rollbackError.message
          );
        }
      }

      console.error(
        "Change password error:",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to change password."
      );

    } finally {
      if (client) {
        client.release();
      }
    }
  }
);

module.exports = router;
