
"use strict";

// ============================================
// KISTISHEBA SECURE DATABASE MIGRATION RUNNER
// ============================================

require("dotenv").config();

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const {
  getMigrationClient,
  closeDatabaseConnection
} = require("../config/database");

const MIGRATIONS_DIR = path.join(__dirname, "migrations");

const MIGRATION_LOCK_ID = 82736491;

/**
 * Generate SHA-256 checksum.
 */
function getChecksum(content) {
  return crypto
    .createHash("sha256")
    .update(content, "utf8")
    .digest("hex");
}

/**
 * Remove outer BEGIN and COMMIT statements.
 * The runner controls transactions itself.
 */
function removeOuterTransaction(sql) {
  let result = sql.trim();

  result = result.replace(
    /^BEGIN\s*;\s*/i,
    ""
  );

  result = result.replace(
    /\s*COMMIT\s*;\s*$/i,
    ""
  );

  return result.trim();
}

/**
 * Read migration files in ascending order.
 */
function getMigrationFiles() {
  if (!fs.existsSync(MIGRATIONS_DIR)) {
    throw new Error(
      `Migration directory not found: ${MIGRATIONS_DIR}`
    );
  }

  const files = fs.readdirSync(MIGRATIONS_DIR);

  const migrationFiles = files
    .filter((file) =>
      /^\d{3}_[a-z0-9_]+\.sql$/i.test(file)
    )
    .sort();

  const migrationNumbers = new Set();

  for (const file of migrationFiles) {
    const number = file.substring(0, 3);

    if (migrationNumbers.has(number)) {
      throw new Error(
        `Duplicate migration number: ${number}`
      );
    }

    migrationNumbers.add(number);
  }

  return migrationFiles;
}

/**
 * Create migration history table.
 */
async function createMigrationTable(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

      migration_name VARCHAR(255) NOT NULL UNIQUE,

      checksum CHAR(64) NOT NULL,

      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

/**
 * Get previously applied migration.
 */
async function getAppliedMigration(client, file) {
  const result = await client.query(
    `
      SELECT
        migration_name,
        checksum,
        applied_at
      FROM schema_migrations
      WHERE migration_name = $1
      LIMIT 1
    `,
    [file]
  );

  return result.rows[0] || null;
}

/**
 * Apply one migration.
 */
async function applyMigration(client, file) {
  const filePath = path.join(MIGRATIONS_DIR, file);

  if (!fs.existsSync(filePath)) {
    throw new Error(
      `Migration file not found: ${file}`
    );
  }

  const originalSql = fs.readFileSync(
    filePath,
    "utf8"
  );

  if (!originalSql.trim()) {
    throw new Error(
      `Migration file is empty: ${file}`
    );
  }

  const checksum = getChecksum(originalSql);

  const existing = await getAppliedMigration(
    client,
    file
  );

  if (existing) {
    const previousChecksum =
      existing.checksum.trim();

    if (previousChecksum !== checksum) {
      throw new Error(
        `Checksum mismatch in ${file}. ` +
        "An applied migration was modified. " +
        "Create a new migration instead."
      );
    }

    console.log(`[SKIP] ${file}`);

    return false;
  }

  const sql = removeOuterTransaction(originalSql);

  if (!sql) {
    throw new Error(
      `No executable SQL found in ${file}`
    );
  }

  console.log(`[RUN] ${file}`);

  await client.query("BEGIN");

  try {
    // Run migration SQL.
    await client.query(sql);

    // Record migration in the same transaction.
    await client.query(
      `
        INSERT INTO schema_migrations (
          migration_name,
          checksum
        )
        VALUES ($1, $2)
      `,
      [file, checksum]
    );

    await client.query("COMMIT");

    console.log(`[SUCCESS] ${file}`);

    return true;

  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (rollbackError) {
      console.error(
        "[ROLLBACK ERROR]",
        rollbackError.message
      );
    }

    error.message =
      `Migration ${file} failed: ${error.message}`;

    throw error;
  }
}

/**
 * Verify that the correct database login is being used.
 */
async function verifyMigrationIdentity(client) {
  const result = await client.query(`
    SELECT
      SESSION_USER AS session_user,
      CURRENT_USER AS current_user,
      current_database() AS database_name
  `);

  const identity = result.rows[0];

  if (
    identity.session_user !==
    "kistisheba_migrator_login"
  ) {
    throw new Error(
      "Unsafe migration database identity. " +
      "Expected kistisheba_migrator_login, " +
      `received ${identity.session_user}.`
    );
  }

  if (
    identity.current_user !==
    "kistisheba_migrator_login"
  ) {
    throw new Error(
      "Unexpected PostgreSQL execution role. " +
      "Do not run migrations using an unexpected SET ROLE context."
    );
  }

  console.log(
    `[IDENTITY] ${identity.session_user}`
  );

  console.log(
    `[DATABASE] ${identity.database_name}`
  );
}

/**
 * Main migration process.
 */
async function runMigrations() {
  let client = null;
  let lockAcquired = false;

  try {
    console.log("");
    console.log("======================================");
    console.log(" KISTISHEBA DATABASE MIGRATION");
    console.log("======================================");

    // Use migration-only database connection.
    client = await getMigrationClient();

    // Confirm correct database identity.
    await verifyMigrationIdentity(client);

    // Prevent simultaneous migration processes.
    await client.query(
      "SELECT pg_advisory_lock($1)",
      [MIGRATION_LOCK_ID]
    );

    lockAcquired = true;

    console.log("[LOCK] Migration lock acquired.");

    // Create migration history.
    await createMigrationTable(client);

    const migrationFiles = getMigrationFiles();

    if (migrationFiles.length === 0) {
      console.log("[INFO] No migration files found.");
      return;
    }

    console.log(
      `[INFO] Found ${migrationFiles.length} migration(s).`
    );

    let appliedCount = 0;
    let skippedCount = 0;

    // Apply migrations sequentially.
    for (const file of migrationFiles) {
      const applied = await applyMigration(
        client,
        file
      );

      if (applied) {
        appliedCount++;
      } else {
        skippedCount++;
      }
    }

    console.log("");
    console.log("======================================");
    console.log(" MIGRATION COMPLETED");
    console.log("======================================");
    console.log(`Applied: ${appliedCount}`);
    console.log(`Skipped: ${skippedCount}`);
    console.log("======================================");

  } finally {
    if (client && lockAcquired) {
      try {
        await client.query(
          "SELECT pg_advisory_unlock($1)",
          [MIGRATION_LOCK_ID]
        );

        console.log("[LOCK] Migration lock released.");

      } catch (error) {
        console.error(
          "[LOCK RELEASE ERROR]",
          error.message
        );
      }
    }

    if (client) {
      client.release();
    }
  }
}

/**
 * Start runner and close all connection pools.
 */
async function main() {
  let exitCode = 0;

  try {
    await runMigrations();

  } catch (error) {
    console.error("");
    console.error("======================================");
    console.error(" MIGRATION FAILED");
    console.error("======================================");
    console.error(error.message);
    console.error("======================================");

    exitCode = 1;

  } finally {
    try {
      await closeDatabaseConnection();

    } catch (error) {
      console.error(
        "[DATABASE SHUTDOWN ERROR]",
        error.message
      );

      exitCode = 1;
    }
  }

  process.exitCode = exitCode;
}

main();
