
"use strict";

const crypto = require("crypto");

const {
  findOrCreateCustomer
} = require("./customer.service");

class InstallmentSaleError extends Error {
  constructor(message, statusCode = 400, code = "INSTALLMENT_SALE_ERROR") {
    super(message);
    this.name = "InstallmentSaleError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

const PAYMENT_METHODS = [
  "cash",
  "bank",
  "mobile_wallet",
  "online_gateway",
  "other"
];

function generateCode(prefix) {
  return prefix + crypto.randomBytes(8).toString("hex").toUpperCase();
}

function toMoneyCents(value, fieldName) {
  const number = Number(value);

  if (!Number.isFinite(number) || number < 0) {
    throw new InstallmentSaleError(`${fieldName} is invalid.`);
  }

  const cents = Math.round(number * 100);

  if (!Number.isSafeInteger(cents)) {
    throw new InstallmentSaleError(`${fieldName} is too large.`);
  }

  return cents;
}

function fromCents(cents) {
  return (cents / 100).toFixed(2);
}

function validateDate(value, fieldName) {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}$/.test(value)
  ) {
    throw new InstallmentSaleError(
      `${fieldName} must use YYYY-MM-DD format.`
    );
  }

  const date = new Date(`${value}T00:00:00.000Z`);

  if (
    Number.isNaN(date.getTime()) ||
    date.toISOString().slice(0, 10) !== value
  ) {
    throw new InstallmentSaleError(`${fieldName} is not a valid date.`);
  }

  return value;
}

function validateInstallmentCount(value) {
  const count = Number(value);

  if (
    !Number.isInteger(count) ||
    count < 1 ||
    count > 120
  ) {
    throw new InstallmentSaleError(
      "Installment count must be between 1 and 120."
    );
  }

  return count;
}

function validateItems(items) {
  if (!Array.isArray(items) || items.length === 0 || items.length > 30) {
    throw new InstallmentSaleError(
      "Select between 1 and 30 products."
    );
  }

  const seen = new Set();

  return items.map((item) => {
    if (!item || typeof item !== "object") {
      throw new InstallmentSaleError("Invalid sale item.");
    }

    const productId = String(item.productId || "");

    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(productId)
    ) {
      throw new InstallmentSaleError("Invalid product ID.");
    }

    if (seen.has(productId)) {
      throw new InstallmentSaleError(
        "A product cannot appear more than once. Combine its quantity."
      );
    }

    seen.add(productId);

    const quantity = Number(item.quantity);

    if (
      !Number.isInteger(quantity) ||
      quantity < 1 ||
      quantity > 10000
    ) {
      throw new InstallmentSaleError("Invalid product quantity.");
    }

    return {
      productId,
      quantity
    };
  });
}

function buildSchedule({
  outstandingCents,
  count,
  firstDueDate,
  suppliedDueDates
}) {
  let dueDates;

  if (suppliedDueDates !== undefined) {
    if (
      !Array.isArray(suppliedDueDates) ||
      suppliedDueDates.length !== count
    ) {
      throw new InstallmentSaleError(
        "The number of due dates must match the installment count."
      );
    }

    dueDates = suppliedDueDates.map((date, index) =>
      validateDate(date, `Due date ${index + 1}`)
    );
  } else {
    dueDates = Array.from({ length: count }, (_, index) => {
      const date = new Date(`${firstDueDate}T00:00:00.000Z`);
      const originalDay = date.getUTCDate();

      date.setUTCDate(1);
      date.setUTCMonth(date.getUTCMonth() + index);

      const lastDay = new Date(
        Date.UTC(
          date.getUTCFullYear(),
          date.getUTCMonth() + 1,
          0
        )
      ).getUTCDate();

      date.setUTCDate(Math.min(originalDay, lastDay));

      return date.toISOString().slice(0, 10);
    });
  }

  for (let i = 1; i < dueDates.length; i += 1) {
    if (dueDates[i] <= dueDates[i - 1]) {
      throw new InstallmentSaleError(
        "Installment due dates must be in strictly increasing order."
      );
    }
  }

  const baseAmount = Math.floor(outstandingCents / count);
  let allocated = 0;

  return dueDates.map((dueDate, index) => {
    const amount =
      index === count - 1
        ? outstandingCents - allocated
        : baseAmount;

    allocated += amount;

    if (amount <= 0) {
      throw new InstallmentSaleError(
        "Installment amount must be greater than zero."
      );
    }

    return {
      installmentNumber: index + 1,
      dueDate,
      amountCents: amount
    };
  });
}

/**
 * Creates an installment sale.
 *
 * IMPORTANT:
 * Call this function only inside withTenantTransaction().
 * The caller must provide a transaction client that already
 * has a verified tenant context.
 *
 * This service does not BEGIN, COMMIT, or ROLLBACK.
 */
async function createInstallmentSale({
  client,
  tenantId,
  actorId,
  role,
  customerData,
  items,
  discount = 0,
  downPayment = 0,
  installmentCount,
  firstDueDate,
  dueDates,
  paymentMethod = "cash",
  paymentNotes = null,
  saleDate
}) {
  if (!client || typeof client.query !== "function") {
    throw new InstallmentSaleError(
      "A valid transaction database client is required.",
      500,
      "INVALID_DATABASE_CLIENT"
    );
  }

  if (
    typeof tenantId !== "string" ||
    !tenantId.trim() ||
    typeof actorId !== "string" ||
    !actorId.trim()
  ) {
    throw new InstallmentSaleError(
      "Authenticated showroom and user information are required.",
      403,
      "INVALID_TENANT_CONTEXT"
    );
  }

  if (!["owner", "staff"].includes(role)) {
    throw new InstallmentSaleError(
      "Only showroom owners and authorized staff can create sales.",
      403,
      "SALE_ACCESS_DENIED"
    );
  }

  if (!PAYMENT_METHODS.includes(paymentMethod)) {
    throw new InstallmentSaleError("Invalid payment method.");
  }

  const normalizedItems = validateItems(items);
  const count = validateInstallmentCount(installmentCount);

  const normalizedSaleDate = saleDate
    ? validateDate(saleDate, "Sale date")
    : new Date().toISOString().slice(0, 10);

  const normalizedFirstDueDate = validateDate(
    firstDueDate,
    "First due date"
  );

  const discountCents = toMoneyCents(discount, "Discount");
  const downPaymentCents = toMoneyCents(
    downPayment,
    "Down payment"
  );

  if (role === "staff" && downPaymentCents > 0) {
    const permissionResult = await client.query(
      `SELECT can_collect_installments
       FROM staff_permissions
       WHERE showroom_id = $1
         AND staff_user_id = $2
       LIMIT 1`,
      [tenantId, actorId]
    );

    if (
      permissionResult.rows.length === 0 ||
      permissionResult.rows[0].can_collect_installments !== true
    ) {
      throw new InstallmentSaleError(
        "You need Collect Installments permission to record a down payment.",
        403,
        "COLLECT_PERMISSION_REQUIRED"
      );
    }
  }

  // Get and lock every product inside this showroom.
  const productIds = normalizedItems.map((item) => item.productId);

  const productResult = await client.query(
    `SELECT
       id,
       product_name,
       brand,
       model,
       serial_number,
       selling_price,
       stock_quantity,
       product_status
     FROM inventory_products
     WHERE showroom_id = $1
       AND id = ANY($2::uuid[])
     ORDER BY id
     FOR UPDATE`,
    [tenantId, productIds]
  );

  if (productResult.rows.length !== normalizedItems.length) {
    throw new InstallmentSaleError(
      "One or more products do not exist in this showroom.",
      404,
      "PRODUCT_NOT_FOUND"
    );
  }

  const productMap = new Map(
    productResult.rows.map((product) => [product.id, product])
  );

  let subtotalCents = 0;

  const preparedItems = normalizedItems.map((item) => {
    const product = productMap.get(item.productId);

    if (product.product_status !== "active") {
      throw new InstallmentSaleError(
        `Product "${product.product_name}" is inactive.`
      );
    }

    if (Number(product.stock_quantity) < item.quantity) {
      throw new InstallmentSaleError(
        `Insufficient stock for "${product.product_name}".`
      );
    }

    const unitPriceCents = toMoneyCents(
      product.selling_price,
      `Selling price for ${product.product_name}`
    );

    const lineTotalCents = unitPriceCents * item.quantity;

    if (!Number.isSafeInteger(lineTotalCents)) {
      throw new InstallmentSaleError("Product total is too large.");
    }

    subtotalCents += lineTotalCents;

    if (!Number.isSafeInteger(subtotalCents)) {
      throw new InstallmentSaleError("Sale subtotal is too large.");
    }

    return {
      product,
      quantity: item.quantity,
      unitPriceCents,
      lineTotalCents
    };
  });

  if (discountCents > subtotalCents) {
    throw new InstallmentSaleError(
      "Discount cannot exceed the subtotal."
    );
  }

  const totalCents = subtotalCents - discountCents;
  const outstandingCents = totalCents - downPaymentCents;

  if (totalCents <= 0 || outstandingCents <= 0) {
    throw new InstallmentSaleError(
      "The sale must have a positive outstanding installment balance."
    );
  }

  const schedule = buildSchedule({
    outstandingCents,
    count,
    firstDueDate: normalizedFirstDueDate,
    suppliedDueDates: dueDates
  });

  // Create or reuse the customer in the same transaction.
  const customerResult = await findOrCreateCustomer({
    client,
    tenantId,
    actorId,
    customerData
  });

  const customer = customerResult.customer;

  const saleCode = generateCode("KS-SALE-");

  // Create sale.
  const saleResult = await client.query(
    `INSERT INTO installment_sales (
       showroom_id,
       sale_code,
       customer_user_id,
       sale_date,
       subtotal,
       discount_amount,
       total_amount,
       down_payment,
       outstanding_amount,
       installment_count,
       installment_amount,
       first_due_date,
       status,
       created_by
     )
     VALUES (
       $1, $2, $3, $4, $5, $6, $7,
       $8, $9, $10, $11, $12, 'active', $13
     )
     RETURNING id, sale_code, sale_date, total_amount`,
    [
      tenantId,
      saleCode,
      customer.id,
      normalizedSaleDate,
      fromCents(subtotalCents),
      fromCents(discountCents),
      fromCents(totalCents),
      fromCents(downPaymentCents),
      fromCents(outstandingCents),
      count,
      fromCents(schedule[0].amountCents),
      normalizedFirstDueDate,
      actorId
    ]
  );

  const sale = saleResult.rows[0];

  // Insert sale items and deduct stock.
  for (const item of preparedItems) {
    const product = item.product;

    await client.query(
      `INSERT INTO installment_sale_items (
         showroom_id,
         sale_id,
         product_id,
         product_name,
         brand,
         model,
         serial_number,
         quantity,
         unit_price,
         line_total
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        tenantId,
        sale.id,
        product.id,
        product.product_name,
        product.brand,
        product.model,
        product.serial_number,
        item.quantity,
        fromCents(item.unitPriceCents),
        fromCents(item.lineTotalCents)
      ]
    );

    // The database function performs the controlled stock deduction.
    await client.query(
      `SELECT *
       FROM public.deduct_stock_for_sale($1, $2, $3, $4)`,
      [
        product.id,
        tenantId,
        item.quantity,
        sale.id
      ]
    );
  }

  // Create installment schedule.
  for (const installment of schedule) {
    await client.query(
      `INSERT INTO installment_schedule (
         showroom_id,
         sale_id,
         installment_number,
         due_date,
         due_amount,
         paid_amount,
         status
       )
       VALUES ($1, $2, $3, $4, $5, 0, 'pending')`,
      [
        tenantId,
        sale.id,
        installment.installmentNumber,
        installment.dueDate,
        fromCents(installment.amountCents)
      ]
    );
  }

  // Record confirmed down payment.
  let downPaymentReceipt = null;

  if (downPaymentCents > 0) {
    downPaymentReceipt = generateCode("KS-RCP-");

    await client.query(
      `INSERT INTO installment_payments (
         showroom_id,
         sale_id,
         schedule_id,
         receipt_number,
         payment_type,
         amount,
         payment_method,
         payment_status,
         received_by,
         verified_at,
         verified_by,
         notes
       )
       VALUES (
         $1, $2, NULL, $3, 'down_payment',
         $4, $5, 'confirmed', $6, NOW(), $6, $7
       )`,
      [
        tenantId,
        sale.id,
        downPaymentReceipt,
        fromCents(downPaymentCents),
        paymentMethod,
        actorId,
        paymentNotes
      ]
    );
  }

  // Record sale history.
  await client.query(
    `INSERT INTO installment_sale_history (
       showroom_id,
       sale_id,
       actor_user_id,
       action,
       old_data,
       new_data,
       reason
     )
     VALUES ($1, $2, $3, $4, NULL, $5::jsonb, $6)`,
    [
      tenantId,
      sale.id,
      actorId,
      "SALE_CREATED",
      JSON.stringify({
        saleCode: sale.sale_code,
        customerUserId: customer.id,
        subtotal: fromCents(subtotalCents),
        discount: fromCents(discountCents),
        total: fromCents(totalCents),
        downPayment: fromCents(downPaymentCents),
        outstanding: fromCents(outstandingCents),
        installmentCount: count
      }),
      "Installment sale created"
    ]
  );

  return {
    sale: {
      id: sale.id,
      saleCode: sale.sale_code,
      saleDate: sale.sale_date,
      customer: {
        id: customer.id,
        userCode: customer.userCode,
        fullName: customer.fullName,
        phone: customer.phone,
        created: customerResult.created
      },
      subtotal: fromCents(subtotalCents),
      discount: fromCents(discountCents),
      totalAmount: fromCents(totalCents),
      downPayment: fromCents(downPaymentCents),
      outstandingAmount: fromCents(outstandingCents),
      installmentCount: count,
      installmentSchedule: schedule.map((item) => ({
        installmentNumber: item.installmentNumber,
        dueDate: item.dueDate,
        amount: fromCents(item.amountCents)
      })),
      downPaymentReceipt
    }
  };
}

module.exports = {
  createInstallmentSale,
  InstallmentSaleError
};
