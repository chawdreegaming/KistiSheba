
"use strict";

// Load environment variables before importing database.js
require("dotenv").config();

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const pool = require("../../config/database");

const MIGRATIONS_DIR = path.join(__dirname, "migrations");

// PostgreSQL advisory lock ID for KistiSheba migrations.
const MIGRATION_LOCK_ID = 82736491;

/**
 * Calculate SHA-256 checksum of migration content.
 */
function getChecksum(content) {
  return crypto
    .createHash("sha256")
    .update(content, "utf8")
    .digest("hex");
}

/**
 * Remove the outer BEGIN and COMMIT statements.
 *
 * The runner manages the transaction itself so that
 * migration SQL and migration history are committed together.
 */
function removeOuterTransaction(sql) {
  let result = sql.trim();

  result = result.replace(/^BEGIN\s*;\s*/i, "");
  result = result.replace(/\s*COMMIT\s*;\s*$/i, "");

  return result;
}

/**
 * Read and validate migration files.
 */
function getMigrationFiles() {
  if (!fs.existsSync(MIGRATIONS_DIR)) {
    throw new Error(
      `Migration directory not found: ${MIGRATIONS_DIR}`
    );
  }

  const files = fs.readdirSync(MIGRATIONS_DIR);

  return files
    .filter((file) => /^\d{3}_[a-z0-9_]+\.sql$/i.test(file))
    .sort();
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
 * Apply one migration.
 */
async function applyMigration(client, file) {
  const filePath = path.join(MIGRATIONS_DIR, file);

  const originalSql = fs.readFileSync(filePath, "utf8");

  if (!originalSql.trim()) {
    throw new Error(`Migration file is empty: ${file}`);
  }

  const checksum = getChecksum(originalSql);

  const existing = await client.query(
    `
      SELECT migration_name, checksum
      FROM schema_migrations
      WHERE migration_name = $1
      LIMIT 1
    `,
    [file]
  );

  if (existing.rows.length > 0) {
    const previousChecksum = existing.rows[0].checksum.trim();

    if (previousChecksum !== checksum) {
      throw new Error(
        `Migration checksum mismatch: ${file}. ` +
        "An already-applied migration was modified."
      );
    }

    console.log(`[SKIP] ${file} already applied.`);
    return false;
  }

  const sql = removeOuterTransaction(originalSql);

  console.log(`[RUN] ${file}`);

  await client.query("BEGIN");

  try {
    // Execute the complete migration on the same connection.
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

    throw error;
  }
}

/**
 * Main migration runner.
 */
async function runMigrations() {
  const client = await pool.getClient();

  let lockAcquired = false;

  try {
    console.log("==================================");
    console.log("KistiSheba Database Migration");
    console.log("==================================");

    // Prevent two migration processes from running together.
    await client.query(
      "SELECT pg_advisory_lock($1)",
      [MIGRATION_LOCK_ID]
    );

    lockAcquired = true;

    await createMigrationTable(client);

    const migrationFiles = getMigrationFiles();

    if (migrationFiles.length === 0) {
      console.log("No migration files found.");
      return;
    }

    console.log(
      `Found ${migrationFiles.length} migration file(s).`
    );

    let appliedCount = 0;

    for (const file of migrationFiles) {
      const applied = await applyMigration(client, file);

      if (applied) {
        appliedCount++;
      }
    }

    console.log("----------------------------------");
    console.log(`New migrations applied: ${appliedCount}`);
    console.log("Migration process completed.");
    console.log("----------------------------------");

  } finally {
    if (lockAcquired) {
      try {
        await client.query(
          "SELECT pg_advisory_unlock($1)",
          [MIGRATION_LOCK_ID]
        );
      } catch (error) {
        console.error(
          "[MIGRATION UNLOCK ERROR]",
          error.message
        );
      }
    }

    client.release();
  }
}

/**
 * Start migration process.
 */
runMigrations()
  .catch((error) => {
    console.error("MIGRATION FAILED:", error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    try {
      await pool.end();
    } catch (error) {
      console.error(
        "Database shutdown error:",
        error.message
      );

      process.exitCode = 1;
    }
  });
