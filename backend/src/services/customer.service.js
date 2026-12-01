
"use strict";

const crypto = require("crypto");

const {
  encryptNid,
  maskNid,
  normalizeNid
} = require("../utils/encryption");

const CUSTOMER_ID_PREFIX = "KS-CU-";
const MAX_ID_ATTEMPTS = 5;

class CustomerServiceError extends Error {
  constructor(message, statusCode = 400, code = "CUSTOMER_ERROR") {
    super(message);
    this.name = "CustomerServiceError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

function normalizePhone(phone) {
  if (typeof phone !== "string") {
    throw new CustomerServiceError("Customer phone number is required.");
  }

  const normalized = phone.replace(/[\s()-]/g, "");

  if (!/^\+?[0-9]{10,15}$/.test(normalized)) {
    throw new CustomerServiceError("Invalid customer phone number.");
  }

  return normalized;
}

function cleanText(value, fieldName, maxLength, required = false) {
  if (value === undefined || value === null) {
    if (required) {
      throw new CustomerServiceError(`${fieldName} is required.`);
    }

    return null;
  }

  if (typeof value !== "string") {
    throw new CustomerServiceError(`${fieldName} must be text.`);
  }

  const cleaned = value.trim();

  if (required && !cleaned) {
    throw new CustomerServiceError(`${fieldName} is required.`);
  }

  if (cleaned.length > maxLength) {
    throw new CustomerServiceError(
      `${fieldName} cannot exceed ${maxLength} characters.`
    );
  }

  return cleaned || null;
}

function generateCustomerUserCode() {
  return CUSTOMER_ID_PREFIX + crypto.randomBytes(8).toString("hex").toUpperCase();
}

function getCustomerData(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new CustomerServiceError("Valid customer information is required.");
  }

  const fullName = cleanText(data.fullName, "Customer name", 150, true);
  const phone = normalizePhone(data.phone);

  const email = cleanText(data.email, "Email", 254);
  const address = cleanText(data.address, "Address", 500);
  const district = cleanText(data.district, "District", 100);
  const city = cleanText(data.city, "City", 100);

  const guarantorName = cleanText(
    data.guarantorName,
    "Guarantor name",
    150
  );

  const guarantorPhone = data.guarantorPhone
    ? normalizePhone(data.guarantorPhone)
    : null;

  const guarantorRelationship = cleanText(
    data.guarantorRelationship,
    "Guarantor relationship",
    100
  );

  const guarantorAddress = cleanText(
    data.guarantorAddress,
    "Guarantor address",
    500
  );

  const notes = cleanText(data.notes, "Notes", 2000);

  let nidCiphertext = null;
  let nidLastFour = null;

  if (data.nid !== undefined && data.nid !== null && data.nid !== "") {
    const normalizedNid = normalizeNid(data.nid);

    nidCiphertext = encryptNid(normalizedNid);
    nidLastFour = normalizedNid.slice(-4);
  }

  return {
    fullName,
    phone,
    email,
    address,
    district,
    city,
    guarantorName,
    guarantorPhone,
    guarantorRelationship,
    guarantorAddress,
    notes,
    nidCiphertext,
    nidLastFour
  };
}

/**
 * Find an existing customer or create a new customer.
 *
 * IMPORTANT:
 * - Pass a PostgreSQL client already inside withTenantTransaction().
 * - Do not pass a normal pool connection without tenant context.
 * - tenantId and actorId must come from authenticated server-side context.
 * - This function does not BEGIN or COMMIT the transaction.
 */
async function findOrCreateCustomer({
  client,
  tenantId,
  actorId,
  customerData
}) {
  if (!client || typeof client.query !== "function") {
    throw new CustomerServiceError(
      "A valid tenant transaction client is required.",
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
    throw new CustomerServiceError(
      "Authenticated showroom and user context are required.",
      403,
      "INVALID_TENANT_CONTEXT"
    );
  }

  const data = getCustomerData(customerData);

  // Lock an existing account with this phone number.
  const existingResult = await client.query(
    `SELECT
       id,
       user_code,
       full_name,
       phone,
       email,
       account_type,
       status
     FROM users
     WHERE showroom_id = $1
       AND phone = $2
     LIMIT 1
     FOR UPDATE`,
    [tenantId, data.phone]
  );

  if (existingResult.rows.length > 0) {
    const existing = existingResult.rows[0];

    // Never attach a sale to an owner or staff account.
    if (existing.account_type !== "customer") {
      throw new CustomerServiceError(
        "This phone number is already assigned to a non-customer account in this showroom.",
        409,
        "PHONE_BELONGS_TO_OTHER_ACCOUNT"
      );
    }

    if (existing.status !== "active") {
      throw new CustomerServiceError(
        "This customer account is not active.",
        409,
        "CUSTOMER_ACCOUNT_INACTIVE"
      );
    }

    const profileResult = await client.query(
      `SELECT id
       FROM customer_profiles
       WHERE showroom_id = $1
         AND customer_user_id = $2
       LIMIT 1`,
      [tenantId, existing.id]
    );

    if (profileResult.rows.length === 0) {
      throw new CustomerServiceError(
        "Customer account exists but its profile is missing. Please contact the showroom administrator.",
        409,
        "CUSTOMER_PROFILE_MISSING"
      );
    }

    await client.query(
      `INSERT INTO audit_logs (
         showroom_id,
         actor_user_id,
         action,
         entity_type,
         entity_id,
         new_data
       )
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
      [
        tenantId,
        actorId,
        "CUSTOMER_REUSED",
        "customer",
        existing.id,
        JSON.stringify({
          userCode: existing.user_code,
          phone: data.phone
        })
      ]
    );

    return {
      created: false,
      customer: {
        id: existing.id,
        userId: existing.id,
        userCode: existing.user_code,
        fullName: existing.full_name,
        phone: existing.phone,
        email: existing.email,
        accountType: existing.account_type,
        nidLastFour: null
      }
    };
  }

  // Create a new customer account.
  for (let attempt = 1; attempt <= MAX_ID_ATTEMPTS; attempt += 1) {
    const userCode = generateCustomerUserCode();

    try {
      const userResult = await client.query(
        `INSERT INTO users (
           user_code,
           showroom_id,
           account_type,
           full_name,
           phone,
           email,
           password_hash,
           must_change_password,
           status
         )
         VALUES ($1, $2, 'customer', $3, $4, $5, NULL, TRUE, 'active')
         RETURNING
           id,
           user_code,
           full_name,
           phone,
           email,
           account_type,
           status`,
        [
          userCode,
          tenantId,
          data.fullName,
          data.phone,
          data.email
        ]
      );

      const customer = userResult.rows[0];

      await client.query(
        `INSERT INTO showroom_memberships (
           showroom_id,
           user_id,
           role,
           status
         )
         VALUES ($1, $2, 'customer', 'active')`,
        [tenantId, customer.id]
      );

      await client.query(
        `INSERT INTO customer_profiles (
           showroom_id,
           customer_user_id,
           address,
           district,
           city,
           nid_ciphertext,
           nid_last_four,
           guarantor_name,
           guarantor_phone,
           guarantor_relationship,
           guarantor_address,
           notes
         )
         VALUES (
           $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
         )`,
        [
          tenantId,
          customer.id,
          data.address,
          data.district,
          data.city,
          data.nidCiphertext,
          data.nidLastFour,
          data.guarantorName,
          data.guarantorPhone,
          data.guarantorRelationship,
          data.guarantorAddress,
          data.notes
        ]
      );

      await client.query(
        `INSERT INTO audit_logs (
           showroom_id,
           actor_user_id,
           action,
           entity_type,
           entity_id,
           new_data
         )
         VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
        [
          tenantId,
          actorId,
          "CUSTOMER_CREATED",
          "customer",
          customer.id,
          JSON.stringify({
            userCode: customer.user_code,
            phone: customer.phone,
            nidLastFour: data.nidLastFour
          })
        ]
      );

      return {
        created: true,
        customer: {
          id: customer.id,
          userId: customer.id,
          userCode: customer.user_code,
          fullName: customer.full_name,
          phone: customer.phone,
          email: customer.email,
          accountType: customer.account_type,
          nidLastFour: data.nidLastFour
        }
      };
    } catch (error) {
      // Retry only if the generated user code collided.
      if (
        error.code === "23505" &&
        String(error.constraint || "").includes("user_code") &&
        attempt < MAX_ID_ATTEMPTS
      ) {
        continue;
      }

      if (error.code === "23505") {
        throw new CustomerServiceError(
          "A customer with conflicting account information already exists.",
          409,
          "CUSTOMER_DUPLICATE"
        );
      }

      throw error;
    }
  }

  throw new CustomerServiceError(
    "Could not generate a unique Customer User ID. Please try again.",
    500,
    "CUSTOMER_ID_GENERATION_FAILED"
  );
}

module.exports = {
  findOrCreateCustomer,
  CustomerServiceError,
  normalizePhone
};
