
"use strict";

require("dotenv").config();

const {
  getMigrationClient,
  closeDatabaseConnection
} = require("../config/database");

const SECRET = process.env.DB_CONTEXT_SECRET;

async function setupContextSecret() {
  if (!SECRET || SECRET.length < 32) {
    throw new Error(
      "DB_CONTEXT_SECRET is missing or too short. Use a random secret of at least 32 characters."
    );
  }

  const client = await getMigrationClient();

  try {
    const connection = await client.query(`
      SELECT
        SESSION_USER AS session_user,
        CURRENT_USER AS current_user
    `);

    const identity = connection.rows[0];

    if (
      identity.session_user !== "kistisheba_migrator_login" ||
      identity.current_user !== "kistisheba_migrator_login"
    ) {
      throw new Error(
        "This operation requires the dedicated migration database login."
      );
    }

    await client.query("BEGIN");

    await client.query(
      `
      INSERT INTO app_private.context_secrets (
        id,
        secret,
        updated_at
      )
      VALUES (1, $1, NOW())

      ON CONFLICT (id)
      DO UPDATE SET
        secret = EXCLUDED.secret,
        updated_at = NOW()
      `,
      [SECRET]
    );

    await client.query("COMMIT");

    console.log(
      "Database context secret has been configured successfully."
    );

  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_) {
      // Ignore rollback errors.
    }

    throw error;

  } finally {
    client.release();
    await closeDatabaseConnection();
  }
}

setupContextSecret().catch(async (error) => {
  console.error(
    "Context secret setup failed:",
    error.message
  );

  try {
    await closeDatabaseConnection();
  } catch (_) {
    // Ignore connection cleanup errors.
  }

  process.exitCode = 1;
});
