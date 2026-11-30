
"use strict";

// ============================================
// KISTISHEBA DATABASE MIGRATION RUNNER
// ============================================

// Load environment variables first.
require("dotenv").config();

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// Correct database import path.
const pool = require("../config/database");

const MIGRATIONS_DIR = path.join(__dirname, "migrations");

// PostgreSQL advisory lock ID.
const MIGRATION_LOCK_ID = 82736491;

/**
 * Generate SHA-256 checksum for migration file.
 */
function getChecksum(content) {
  return crypto
    .createHash("sha256")
    .update(content, "utf8")
    .digest("hex");
}

/**
 * Remove migration-level BEGIN and COMMIT statements.
 *
 * The migration runner controls the transaction itself.
 * This ensures migration SQL and migration history
 * are committed together.
 */
function removeOuterTransaction(sql) {
  let result = sql.trim();

  // Remove BEGIN only when it is the first SQL statement.
  result = result.replace(/^BEGIN\s*;\s*/i, "");

  // Remove COMMIT only when it is the final statement.
  result = result.replace(/\s*COMMIT\s*;\s*$/i, "");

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
    .filter((file) => /^\d{3}_[a-z0-9_]+\.sql$/i.test(file))
    .sort();

  // Prevent duplicate migration numbers.
  const migrationNumbers = new Set();

  for (const file of migrationFiles) {
    const number = file.substring(0, 3);

    if (migrationNumbers.has(number)) {
      throw new Error(
        `Duplicate migration number detected: ${number}`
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
 * Check whether a migration has already been applied.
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
    throw new Error(`Migration file not found: ${file}`);
  }

  const originalSql = fs.readFileSync(filePath, "utf8");

  if (!originalSql.trim()) {
    throw new Error(`Migration file is empty: ${file}`);
  }

  const checksum = getChecksum(originalSql);

  // Check migration history.
  const existing = await getAppliedMigration(client, file);

  if (existing) {
    const previousChecksum = existing.checksum.trim();

    if (previousChecksum !== checksum) {
      throw new Error(
        `Migration checksum mismatch: ${file}. ` +
        "This migration was already applied but its contents changed. " +
        "Create a new migration instead of modifying an applied file."
      );
    }

    console.log(`[SKIP] ${file} already applied.`);

    return false;
  }

  const sql = removeOuterTransaction(originalSql);

  if (!sql) {
    throw new Error(`No executable SQL found in ${file}`);
  }

  console.log(`[RUN] ${file}`);

  await client.query("BEGIN");

  try {
    // Execute the complete migration on this connection.
    await client.query(sql);

    // Save migration history in the same transaction.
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

    error.message = `Migration ${file} failed: ${error.message}`;

    throw error;
  }
}

/**
 * Main migration process.
 */
async function runMigrations() {
  let client;
  let lockAcquired = false;

  try {
    console.log("");
    console.log("======================================");
    console.log("       KISTISHEBA MIGRATION");
    console.log("======================================");

    // Get one dedicated PostgreSQL connection.
    client = await pool.getClient();

    // Prevent concurrent migration processes.
    await client.query(
      "SELECT pg_advisory_lock($1)",
      [MIGRATION_LOCK_ID]
    );

    lockAcquired = true;

    console.log("[LOCK] Migration lock acquired.");

    // Create migration history table.
    await createMigrationTable(client);

    // Read migration files.
    const migrationFiles = getMigrationFiles();

    if (migrationFiles.length === 0) {
      console.log("[INFO] No migration files found.");
      return;
    }

    console.log(
      `[INFO] Found ${migrationFiles.length} migration file(s).`
    );

    let appliedCount = 0;
    let skippedCount = 0;

    // Execute migrations in order.
    for (const file of migrationFiles) {
      const applied = await applyMigration(client, file);

      if (applied) {
        appliedCount++;
      } else {
        skippedCount++;
      }
    }

    console.log("");
    console.log("======================================");
    console.log("       MIGRATION COMPLETED");
    console.log("======================================");
    console.log(`Applied: ${appliedCount}`);
    console.log(`Skipped: ${skippedCount}`);
    console.log("======================================");

  } finally {
    // Release advisory lock before releasing connection.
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
 * Start migration runner and close the connection pool.
 */
async function main() {
  let exitCode = 0;

  try {
    await runMigrations();

  } catch (error) {
    console.error("");
    console.error("======================================");
    console.error("       MIGRATION FAILED");
    console.error("======================================");
    console.error(error.message);
    console.error("======================================");

    exitCode = 1;

  } finally {
    try {
      await pool.closeDatabaseConnection();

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
