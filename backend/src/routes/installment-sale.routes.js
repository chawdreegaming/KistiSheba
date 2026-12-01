
"use strict";

const express = require("express");

const { authenticateToken } = require("../middleware/auth");
const { withTenantTransaction } = require("../database/tenant-transaction");

const {
  createInstallmentSale,
  InstallmentSaleError
} = require("../services/installment-sale.service");

const router = express.Router();

router.use(authenticateToken);

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function getAuthenticatedUser(req) {
  const user = req.user;

  if (!user || typeof user !== "object") {
    throw new InstallmentSaleError(
      "Authentication information is missing.",
      401,
      "AUTHENTICATION_REQUIRED"
    );
  }

  const userId = user.userId || user.id;
  const tenantId = user.tenantId || user.showroomId;
  const role = user.role;

  if (
    typeof userId !== "string" ||
    !UUID_PATTERN.test(userId)
  ) {
    throw new InstallmentSaleError(
      "Invalid authenticated user.",
      401,
      "INVALID_USER"
    );
  }

  if (
    typeof tenantId !== "string" ||
    !UUID_PATTERN.test(tenantId)
  ) {
    throw new InstallmentSaleError(
      "Invalid showroom authentication.",
      403,
      "INVALID_SHOWROOM"
    );
  }

  if (!["owner", "staff"].includes(role)) {
    throw new InstallmentSaleError(
      "You are not allowed to create installment sales.",
      403,
      "SALE_ACCESS_DENIED"
    );
  }

  return {
    userId,
    tenantId,
    role
  };
}

function validateSaleBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new InstallmentSaleError("Invalid sale request.");
  }

  if (
    !body.customer ||
    typeof body.customer !== "object" ||
    Array.isArray(body.customer)
  ) {
    throw new InstallmentSaleError(
      "Customer information is required."
    );
  }

  if (!Array.isArray(body.items) || body.items.length === 0) {
    throw new InstallmentSaleError(
      "At least one product is required."
    );
  }

  if (
    body.paymentMethod &&
    !["cash", "bank", "mobile_wallet", "other"].includes(
      body.paymentMethod
    )
  ) {
    throw new InstallmentSaleError(
      "Unsupported down payment method. Online payments must use verified gateway processing."
    );
  }

  if (
    body.dueDates !== undefined &&
    !Array.isArray(body.dueDates)
  ) {
    throw new InstallmentSaleError(
      "Due dates must be provided as an array."
    );
  }
}

/**
 * POST /api/installment-sales
 *
 * Creates:
 * - Customer account or reuses an existing customer
 * - Installment sale
 * - Sale items
 * - Stock deduction
 * - Down payment receipt, if applicable
 * - Installment schedule
 * - Sale history
 *
 * All database operations run inside one tenant transaction.
 */
router.post("/", async (req, res, next) => {
  try {
    const auth = getAuthenticatedUser(req);

    validateSaleBody(req.body);

    const result = await withTenantTransaction(
      req,
      async (client) => {
        return createInstallmentSale({
          client,

          // Never accept these values from the request body.
          tenantId: auth.tenantId,
          actorId: auth.userId,
          role: auth.role,

          customerData: req.body.customer,
          items: req.body.items,

          discount: req.body.discount ?? 0,
          downPayment: req.body.downPayment ?? 0,

          installmentCount: req.body.installmentCount,
          firstDueDate: req.body.firstDueDate,
          dueDates: req.body.dueDates,

          paymentMethod: req.body.paymentMethod || "cash",
          paymentNotes: req.body.paymentNotes || null,
          saleDate: req.body.saleDate
        });
      }
    );

    return res.status(201).json({
      success: true,
      message: "Installment sale created successfully.",
      data: result
    });
  } catch (error) {
    next(error);
  }
});

module.exports = router;
