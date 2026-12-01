
"use strict";

const crypto = require("crypto");

const {
  encryptNid,
  normalizeNid
} = require("../utils/encryption");

const CUSTOMER_ID_PREFIX = "KS-CU-";
const MAX_ID_ATTEMPTS = 5;

class CustomerServiceError extends Error {
  constructor(
    message,
    statusCode = 400,
    code = "CUSTOMER_ERROR"
  ) {
    super(message);

    this.name = "CustomerServiceError";
    this.statusCode = statusCode;
    this.code = code;
    this.isOperational = statusCode >= 400 && statusCode < 500;

    Error.captureStackTrace?.(this, CustomerServiceError);
  }
}

function normalizePhone(phone) {
  if (typeof phone !== "string") {
    throw new CustomerServiceError(
      "Customer phone number is required."
    );
  }

  const normalized = phone.replace(/[\s()-]/g, "");

  if (!/^\+?[0-9]{10,15}$/.test(normalized)) {
    throw new CustomerServiceError(
      "Invalid customer phone number."
    );
  }

  return normalized;
}

function cleanText(
  value,
  fieldName,
  maxLength,
  required = false
) {
  if (value === undefined || value === null) {
    if (required) {
      throw new CustomerServiceError(
        `${fieldName} is required.`
      );
    }

    return null;
  }

  if (typeof value !== "string") {
    throw new CustomerServiceError(
      `${fieldName} must be text.`
    );
  }

  const cleaned = value.trim();

  if (required && !cleaned) {
    throw new CustomerServiceError(
      `${fieldName} is required.`
    );
  }

  if (cleaned.length > maxLength) {
    throw new CustomerServiceError(
      `${fieldName} cannot exceed ${maxLength} characters.`
    );
  }

  return cleaned || null;
}

function generateCustomerUserCode() {
  return (
    CUSTOMER_ID_PREFIX +
    crypto.randomBytes(8).toString("hex").toUpperCase()
  );
}

function getCustomerData(data) {
  if (
    !data ||
    typeof data !== "object" ||
    Array.isArray(data)
  ) {
    throw new CustomerServiceError(
      "Valid customer information is required."
    );
  }

  const fullName = cleanText(
    data.fullName,
    "Customer name",
    150,
    true
  );

  const phone = normalizePhone(data.phone);

  const email = cleanText(
    data.email,
    "Email",
    254
  );

  const address = cleanText(
    data.address,
    "Address",
    500
  );

  const district = cleanText(
    data.district,
    "District",
    100
  );

  const city = cleanText(
    data.city,
    "City",
    100
  );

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

  const notes = cleanText(
    data.notes,
    "Notes",
    2000
  );

  let nidCiphertext = null;
  let nidLastFour = null;

  if (
    data.nid !== undefined &&
    data.nid !== null &&
    data.nid !== ""
  ) {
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
 * Requirements:
 * - Must run inside withTenantTransaction().
 * - Must receive the authenticated tenant and actor.
 * - Never pass an ordinary pool connection.
 * - This function never begins or commits a transaction.
 */
async function findOrCreateCustomer({
  client,
  tenantId,
  actorId,
  customerData
}) {
  if (
    !client ||
    typeof client.query !== "function"
  ) {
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

  // ----------------------------------------
  // 1. Serialize customer creation per phone
  // ----------------------------------------

  // hashtextextended is available in supported
  // PostgreSQL versions. The lock is transaction-scoped.
  await client.query(
    `
    SELECT pg_advisory_xact_lock(
      hashtextextended($1, 0)
    )
    `,
    [
      `${tenantId}:${data.phone}`
    ]
  );

  // ----------------------------------------
  // 2. Find existing customer
  // ----------------------------------------

  const existingResult = await client.query(
    `
    SELECT
      id,
      user_code,
      full_name,
      phone,
      email,
      account_type,
      status

    FROM public.users

    WHERE showroom_id = $1
      AND phone = $2

    LIMIT 1
    FOR UPDATE
    `,
    [
      tenantId,
      data.phone
    ]
  );

  if (existingResult.rows.length > 0) {
    const existing = existingResult.rows[0];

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

    // --------------------------------------
    // 3. Verify customer profile
    // --------------------------------------

    const profileResult = await client.query(
      `
      SELECT
        id,
        nid_last_four

      FROM public.customer_profiles

      WHERE showroom_id = $1
        AND customer_user_id = $2

      LIMIT 1
      `,
      [
        tenantId,
        existing.id
      ]
    );

    if (profileResult.rows.length === 0) {
      throw new CustomerServiceError(
        "Customer account exists but its profile is missing. Please contact the showroom administrator.",
        409,
        "CUSTOMER_PROFILE_MISSING"
      );
    }

    const profile = profileResult.rows[0];

    // --------------------------------------
    // 4. Audit customer reuse
    // --------------------------------------

    await client.query(
      `
      INSERT INTO public.audit_logs (
        showroom_id,
        actor_user_id,
        action,
        entity_type,
        entity_id,
        new_data
      )
      VALUES (
        $1,
        $2,
        'CUSTOMER_REUSED',
        'customer',
        $3,
        $4::jsonb
      )
      `,
      [
        tenantId,
        actorId,
        existing.id,
        JSON.stringify({
          userCode: existing.user_code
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
        nidLastFour: profile.nid_last_four
      }
    };
  }

  // ----------------------------------------
  // 5. Create new customer
  // ----------------------------------------

  for (
    let attempt = 1;
    attempt <= MAX_ID_ATTEMPTS;
    attempt += 1
  ) {
    const userCode = generateCustomerUserCode();

    // ON CONFLICT DO NOTHING prevents a duplicate
    // user_code from aborting the current transaction.
    const userResult = await client.query(
      `
      INSERT INTO public.users (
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
      VALUES (
        $1,
        $2,
        'customer',
        $3,
        $4,
        $5,
        NULL,
        TRUE,
        'active'
      )

      ON CONFLICT DO NOTHING

      RETURNING
        id,
        user_code,
        full_name,
        phone,
        email,
        account_type,
        status
      `,
      [
        userCode,
        tenantId,
        data.fullName,
        data.phone,
        data.email
      ]
    );

    // --------------------------------------
    // 6. Retry if another unique constraint
    // prevented insertion
    // --------------------------------------

    if (userResult.rows.length === 0) {
      const conflictResult = await client.query(
        `
        SELECT
          id,
          user_code,
          full_name,
          phone,
          email,
          account_type,
          status

        FROM public.users

        WHERE showroom_id = $1
          AND phone = $2

        LIMIT 1
        FOR UPDATE
        `,
        [
          tenantId,
          data.phone
        ]
      );

      if (conflictResult.rows.length > 0) {
        const existing = conflictResult.rows[0];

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
          `
          SELECT nid_last_four
          FROM public.customer_profiles
          WHERE showroom_id = $1
            AND customer_user_id = $2
          LIMIT 1
          `,
          [
            tenantId,
            existing.id
          ]
        );

        if (profileResult.rows.length === 0) {
          throw new CustomerServiceError(
            "Customer account exists but its profile is missing.",
            409,
            "CUSTOMER_PROFILE_MISSING"
          );
        }

        await client.query(
          `
          INSERT INTO public.audit_logs (
            showroom_id,
            actor_user_id,
            action,
            entity_type,
            entity_id,
            new_data
          )
          VALUES (
            $1,
            $2,
            'CUSTOMER_REUSED',
            'customer',
            $3,
            $4::jsonb
          )
          `,
          [
            tenantId,
            actorId,
            existing.id,
            JSON.stringify({
              userCode: existing.user_code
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
            nidLastFour:
              profileResult.rows[0].nid_last_four
          }
        };
      }

      // No phone match means another unique key
      // (normally user_code) caused the conflict.
      if (attempt < MAX_ID_ATTEMPTS) {
        continue;
      }

      break;
    }

    const customer = userResult.rows[0];

    // --------------------------------------
    // 7. Create customer membership
    // --------------------------------------

    await client.query(
      `
      INSERT INTO public.showroom_memberships (
        showroom_id,
        user_id,
        role,
        status
      )
      VALUES (
        $1,
        $2,
        'customer',
        'active'
      )
      `,
      [
        tenantId,
        customer.id
      ]
    );

    // --------------------------------------
    // 8. Create customer profile
    // --------------------------------------

    await client.query(
      `
      INSERT INTO public.customer_profiles (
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
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9, $10, $11, $12
      )
      `,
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

    // --------------------------------------
    // 9. Create audit log
    // --------------------------------------

    await client.query(
      `
      INSERT INTO public.audit_logs (
        showroom_id,
        actor_user_id,
        action,
        entity_type,
        entity_id,
        new_data
      )
      VALUES (
        $1,
        $2,
        'CUSTOMER_CREATED',
        'customer',
        $3,
        $4::jsonb
      )
      `,
      [
        tenantId,
        actorId,
        customer.id,
        JSON.stringify({
          userCode: customer.user_code
        })
      ]
    );

    // --------------------------------------
    // 10. Return customer
    // --------------------------------------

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
