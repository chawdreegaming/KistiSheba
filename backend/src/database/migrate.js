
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

const EXPECTED_MIGRATION_USER =
  "kistisheba_migrator_login";


// ============================================
// 1. SHA-256 CHECKSUM
// ============================================

function getChecksum(content) {
  return crypto
    .createHash("sha256")
    .update(content, "utf8")
    .digest("hex");
}


// ============================================
// 2. SQL STATEMENT SCANNER
// ============================================

/**
 * Split SQL into top-level statements.
 *
 * Handles:
 * - Single quoted strings
 * - Double quoted identifiers
 * - Dollar quoted function bodies
 * - Line comments
 * - Block comments
 *
 * Semicolons inside strings, comments and
 * PL/pgSQL function bodies are ignored.
 */
function splitSqlStatements(sql) {
  const statements = [];

  let current = "";
  let index = 0;

  let singleQuoted = false;
  let doubleQuoted = false;
  let lineComment = false;
  let blockCommentDepth = 0;

  let dollarTag = null;

  while (index < sql.length) {
    const char = sql[index];
    const next = sql[index + 1];

    // --------------------------------------
    // Line comments
    // --------------------------------------

    if (lineComment) {
      current += char;

      if (char === "\n") {
        lineComment = false;
      }

      index++;
      continue;
    }

    // --------------------------------------
    // Block comments, including nested blocks
    // --------------------------------------

    if (blockCommentDepth > 0) {
      if (char === "/" && next === "*") {
        current += "/*";
        blockCommentDepth++;
        index += 2;
        continue;
      }

      if (char === "*" && next === "/") {
        current += "*/";
        blockCommentDepth--;
        index += 2;
        continue;
      }

      current += char;
      index++;
      continue;
    }

    // --------------------------------------
    // Dollar quoted strings
    // --------------------------------------

    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, index)) {
        current += dollarTag;
        index += dollarTag.length;
        dollarTag = null;
        continue;
      }

      current += char;
      index++;
      continue;
    }

    // --------------------------------------
    // Single quoted strings
    // --------------------------------------

    if (singleQuoted) {
      current += char;

      if (char === "'" && next === "'") {
        current += next;
        index += 2;
        continue;
      }

      if (char === "'" && sql[index - 1] !== "\\") {
        singleQuoted = false;
      }

      index++;
      continue;
    }

    // --------------------------------------
    // Double quoted identifiers
    // --------------------------------------

    if (doubleQuoted) {
      current += char;

      if (char === '"' && next === '"') {
        current += next;
        index += 2;
        continue;
      }

      if (char === '"') {
        doubleQuoted = false;
      }

      index++;
      continue;
    }

    // --------------------------------------
    // Start line comment
    // --------------------------------------

    if (char === "-" && next === "-") {
      current += "--";
      lineComment = true;
      index += 2;
      continue;
    }

    // --------------------------------------
    // Start block comment
    // --------------------------------------

    if (char === "/" && next === "*") {
      current += "/*";
      blockCommentDepth = 1;
      index += 2;
      continue;
    }

    // --------------------------------------
    // Start single quoted string
    // --------------------------------------

    if (char === "'") {
      current += char;
      singleQuoted = true;
      index++;
      continue;
    }

    // --------------------------------------
    // Start double quoted identifier
    // --------------------------------------

    if (char === '"') {
      current += char;
      doubleQuoted = true;
      index++;
      continue;
    }

    // --------------------------------------
    // Start dollar quoted string
    // --------------------------------------

    if (char === "$") {
      const match = sql
        .slice(index)
        .match(/^\$[a-zA-Z_][a-zA-Z0-9_]*\$|^\$\$/);

      if (match) {
        dollarTag = match[0];
        current += dollarTag;
        index += dollarTag.length;
        continue;
      }
    }

    // --------------------------------------
    // Top-level statement separator
    // --------------------------------------

    if (char === ";") {
      current += char;

      if (current.trim()) {
        statements.push(current.trim());
      }

      current = "";
      index++;
      continue;
    }

    current += char;
    index++;
  }

  if (
    singleQuoted ||
    doubleQuoted ||
    dollarTag !== null ||
    blockCommentDepth > 0
  ) {
    throw new Error(
      "Migration contains an unfinished SQL string, identifier, dollar quote or block comment."
    );
  }

  if (current.trim()) {
    statements.push(current.trim());
  }

  return statements;
}


// ============================================
// 3. GET FIRST SQL KEYWORD
// ============================================

function getFirstSqlKeyword(statement) {
  const cleaned = statement
    .replace(/^\s*(?:(?:--[^\n]*(?:\n|$))|(?:\/\*[\s\S]*?\*\/)\s*)*/g, "")
    .trim();

  const match = cleaned.match(/^([a-zA-Z]+)/);

  return match
    ? match[1].toUpperCase()
    : null;
}


// ============================================
// 4. VALIDATE MIGRATION TRANSACTION
// ============================================

/**
 * Migration files must have:
 *
 * BEGIN;
 * SQL statements...
 * COMMIT;
 *
 * Nested transaction commands are rejected.
 */
function removeOuterTransaction(sql) {
  const statements = splitSqlStatements(sql);

  if (statements.length < 3) {
    throw new Error(
      "Migration must contain BEGIN, SQL statements and COMMIT."
    );
  }

  const firstKeyword =
    getFirstSqlKeyword(statements[0]);

  const lastKeyword =
    getFirstSqlKeyword(
      statements[statements.length - 1]
    );

  if (firstKeyword !== "BEGIN") {
    throw new Error(
      "Migration must start with BEGIN;."
    );
  }

  if (lastKeyword !== "COMMIT") {
    throw new Error(
      "Migration must end with COMMIT;."
    );
  }

  const forbiddenCommands = new Set([
    "BEGIN",
    "START",
    "COMMIT",
    "END",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "PREPARE"
  ]);

  for (
    let index = 1;
    index < statements.length - 1;
    index++
  ) {
    const keyword =
      getFirstSqlKeyword(statements[index]);

    if (forbiddenCommands.has(keyword)) {
      throw new Error(
        `Nested transaction command "${keyword}" is not allowed.`
      );
    }
  }

  const executableStatements =
    statements.slice(1, -1);

  if (executableStatements.length === 0) {
    throw new Error(
      "Migration contains no executable SQL."
    );
  }

  return executableStatements.join("\n\n");
}


// ============================================
// 5. READ MIGRATION FILES
// ============================================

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


// ============================================
// 6. VALIDATE ALL MIGRATION FILES
// ============================================

/**
 * Preflight all pending SQL files before
 * executing any migration.
 *
 * Already-applied migrations are still checked
 * for checksum consistency separately.
 */
function readMigrationFile(file) {
  const filePath = path.join(
    MIGRATIONS_DIR,
    file
  );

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

  return {
    originalSql,
    executableSql: removeOuterTransaction(originalSql),
    checksum: getChecksum(originalSql)
  };
}


// ============================================
// 7. CREATE MIGRATION HISTORY TABLE
// ============================================

async function createMigrationTable(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS public.schema_migrations (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

      migration_name VARCHAR(255) NOT NULL UNIQUE,

      checksum CHAR(64) NOT NULL,

      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}


// ============================================
// 8. GET APPLIED MIGRATION
// ============================================

async function getAppliedMigration(
  client,
  file
) {
  const result = await client.query(
    `
    SELECT
      migration_name,
      checksum,
      applied_at

    FROM public.schema_migrations

    WHERE migration_name = $1

    LIMIT 1
    `,
    [file]
  );

  return result.rows[0] || null;
}


// ============================================
// 9. APPLY ONE MIGRATION
// ============================================

async function applyMigration(
  client,
  file,
  migration
) {
  const {
    executableSql,
    checksum
  } = migration;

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

  console.log(`[RUN] ${file}`);

  await client.query("BEGIN");

  try {
    // Execute migration SQL.
    await client.query(executableSql);

    // Save history in the same transaction.
    await client.query(
      `
      INSERT INTO public.schema_migrations (
        migration_name,
        checksum
      )
      VALUES ($1, $2)
      `,
      [
        file,
        checksum
      ]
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


// ============================================
// 10. VERIFY MIGRATION DATABASE IDENTITY
// ============================================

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
    EXPECTED_MIGRATION_USER
  ) {
    throw new Error(
      "Unsafe migration database identity. " +
      `Expected ${EXPECTED_MIGRATION_USER}, ` +
      `received ${identity.session_user}.`
    );
  }

  if (
    identity.current_user !==
    EXPECTED_MIGRATION_USER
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


// ============================================
// 11. MAIN MIGRATION PROCESS
// ============================================

async function runMigrations() {
  let client = null;
  let lockAcquired = false;

  try {
    console.log("");
    console.log("======================================");
    console.log(" KISTISHEBA DATABASE MIGRATION");
    console.log("======================================");

    // Dedicated migration database connection.
    client = await getMigrationClient();

    // Verify database identity.
    await verifyMigrationIdentity(client);

    // Acquire PostgreSQL advisory lock.
    await client.query(
      "SELECT pg_advisory_lock($1)",
      [MIGRATION_LOCK_ID]
    );

    lockAcquired = true;

    console.log(
      "[LOCK] Migration lock acquired."
    );

    // Create migration history.
    await createMigrationTable(client);

    const migrationFiles = getMigrationFiles();

    if (migrationFiles.length === 0) {
      console.log(
        "[INFO] No migration files found."
      );

      return;
    }

    console.log(
      `[INFO] Found ${migrationFiles.length} migration(s).`
    );

    // --------------------------------------
    // Preflight all migration SQL
    // --------------------------------------

    const migrationData = new Map();

    for (const file of migrationFiles) {
      try {
        migrationData.set(
          file,
          readMigrationFile(file)
        );

      } catch (error) {
        error.message =
          `Preflight failed for ${file}: ${error.message}`;

        throw error;
      }
    }

    console.log(
      "[PREFLIGHT] Migration SQL structure validated."
    );

    // --------------------------------------
    // Apply migrations sequentially
    // --------------------------------------

    let appliedCount = 0;
    let skippedCount = 0;

    for (const file of migrationFiles) {
      const migration = migrationData.get(file);

      const applied = await applyMigration(
        client,
        file,
        migration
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
    // --------------------------------------
    // Release advisory lock
    // --------------------------------------

    if (client && lockAcquired) {
      try {
        await client.query(
          "SELECT pg_advisory_unlock($1)",
          [MIGRATION_LOCK_ID]
        );

        console.log(
          "[LOCK] Migration lock released."
        );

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


// ============================================
// 12. START RUNNER AND CLOSE CONNECTIONS
// ============================================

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


// ============================================
// 13. EXPORTS FOR TESTING
// ============================================

module.exports = {
  getChecksum,
  splitSqlStatements,
  removeOuterTransaction,
  getMigrationFiles,
  readMigrationFile,
  runMigrations
};


// Run only when this file is executed directly.
if (require.main === module) {
  main();
}
