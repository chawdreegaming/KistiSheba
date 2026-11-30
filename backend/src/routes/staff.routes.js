
/*
=====================================================
PATCH /api/staff/:id/status

Suspend or reactivate a staff account.
Only the showroom Owner can perform this action.

Body:
{
  "status": "suspended"
}

or

{
  "status": "active"
}
=====================================================
*/

router.patch(
  "/:id/status",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "owner") {
      return sendError(
        res,
        403,
        "Only the Showroom Owner can change staff account status."
      );
    }

    const staffId = req.params.id;

    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(staffId)
    ) {
      return sendError(
        res,
        400,
        "Invalid staff ID."
      );
    }

    const newStatus =
      typeof req.body.status === "string"
        ? req.body.status.trim().toLowerCase()
        : "";

    if (!["active", "suspended"].includes(newStatus)) {
      return sendError(
        res,
        400,
        "Status must be either active or suspended."
      );
    }

    if (staffId === req.user.userId) {
      return sendError(
        res,
        400,
        "You cannot change your own account status through staff management."
      );
    }

    try {
      const result = await withTenantTransaction(
        req,
        async (client, identity) => {
          if (identity.role !== "owner") {
            const error = new Error(
              "Only the showroom owner can manage staff."
            );
            error.statusCode = 403;
            throw error;
          }

          const staffResult = await client.query(
            `
            SELECT
              u.id,
              u.user_code,
              u.full_name,
              u.status AS user_status,
              m.id AS membership_id,
              m.status AS membership_status

            FROM users u

            INNER JOIN showroom_memberships m
              ON m.user_id = u.id
             AND m.showroom_id = u.showroom_id
             AND m.role = 'staff'

            WHERE u.id = $1
              AND u.showroom_id = $2
              AND u.account_type = 'staff'

            FOR UPDATE OF u, m
            `,
            [
              staffId,
              identity.tenantId
            ]
          );

          if (staffResult.rowCount !== 1) {
            const error = new Error(
              "Staff account not found in your showroom."
            );
            error.statusCode = 404;
            throw error;
          }

          const staff = staffResult.rows[0];

          if (
            staff.user_status === "blocked" ||
            staff.user_status === "inactive"
          ) {
            const error = new Error(
              "This staff account cannot be reactivated through this operation."
            );
            error.statusCode = 409;
            throw error;
          }

          if (
            staff.user_status === "pending"
          ) {
            const error = new Error(
              "This staff account has not completed activation."
            );
            error.statusCode = 409;
            throw error;
          }

          const membershipStatus =
            newStatus === "active"
              ? "active"
              : "suspended";

          await client.query(
            `
            UPDATE users

            SET
              status = $1,
              updated_at = NOW()

            WHERE id = $2
              AND showroom_id = $3
              AND account_type = 'staff'
            `,
            [
              newStatus,
              staffId,
              identity.tenantId
            ]
          );

          await client.query(
            `
            UPDATE showroom_memberships

            SET status = $1

            WHERE id = $2
              AND showroom_id = $3
              AND user_id = $4
              AND role = 'staff'
            `,
            [
              membershipStatus,
              staff.membership_id,
              identity.tenantId,
              staffId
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
              old_data,
              new_data
            )
            VALUES (
              $1,
              $2,
              $3,
              'user',
              $4,
              $5::jsonb,
              $6::jsonb
            )
            `,
            [
              identity.tenantId,
              identity.userId,
              newStatus === "suspended"
                ? "STAFF_SUSPENDED"
                : "STAFF_REACTIVATED",
              staffId,
              JSON.stringify({
                userStatus: staff.user_status,
                membershipStatus: staff.membership_status
              }),
              JSON.stringify({
                userStatus: newStatus,
                membershipStatus
              })
            ]
          );

          return {
            id: staff.id,
            userId: staff.user_code,
            fullName: staff.full_name,
            status: newStatus,
            membershipStatus
          };
        }
      );

      return res.status(200).json({
        success: true,
        message:
          newStatus === "suspended"
            ? "Staff account suspended successfully."
            : "Staff account reactivated successfully.",
        staff: result
      });

    } catch (error) {
      if (error.statusCode) {
        return sendError(
          res,
          error.statusCode,
          error.message
        );
      }

      console.error("Staff status update error:", error);

      return sendError(
        res,
        500,
        "Unable to update staff account status."
      );
    }
  }
);
