
"use strict";

require("dotenv").config();

const fs = require("fs");
const path = require("path");
const { pool } = require("../config/database");

const MIGRATION_LOCK_ID = 2026113001;

const migrations = [
  {
    version: "001_initial_schema",
    file: path.join(__dirname, "schema.sql")
  }
];

const migrationsDirectory = path.join(__dirname, "migrations");

function removeTransactionStatements(sql) {
  return sql
    .replace(/^\s*BEGIN\s*;\s*/i, "")
    .replace(/\s*COMMIT\s*;\s*$/i, "");
}

function getMigrationFiles() {
  if (!fs.existsSync(migrationsDirectory)) {
    return [];
  }

  const files = fs
    .readdirSync(migrationsDirectory)
    .filter((file) => file.endsWith(".sql"))
    .sort();

  return files.map((file) => ({
    version: file.replace(/\.sql$/i, ""),
    file: path.join(migrationsDirectory, file)
  }));
}

async function ensureMigrationTable(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id BIGSERIAL PRIMARY KEY,
      version VARCHAR(255) NOT NULL UNIQUE,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

async function runMigration(client, migration) {
  const existing = await client.query(
    `SELECT version FROM schema_migrations WHERE version = $1`,
    [migration.version]
  );

  if (existing.rowCount > 0) {
    console.log(`Already applied: ${migration.version}`);
    return;
  }

  if (!fs.existsSync(migration.file)) {
    throw new Error(`Migration file not found: ${migration.file}`);
  }

  console.log(`Running migration: ${migration.version}`);

  const rawSql = fs.readFileSync(migration.file, "utf8");
  const sql = removeTransactionStatements(rawSql);

  await client.query("BEGIN");

  try {
    if (sql.trim()) {
      await client.query(sql);
    }

    await client.query(
      `INSERT INTO schema_migrations (version) VALUES ($1)`,
      [migration.version]
    );

    await client.query("COMMIT");

    console.log(`Migration completed: ${migration.version}`);
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  }
}

async function migrate() {
  const client = await pool.connect();

  let lockAcquired = false;

  try {
    await client.query(
      "SELECT pg_advisory_lock($1)",
      [MIGRATION_LOCK_ID]
    );

    lockAcquired = true;

    console.log("KistiSheba database migration started.");

    await ensureMigrationTable(client);

    const allMigrations = [
      ...migrations,
      ...getMigrationFiles()
    ];

    for (const migration of allMigrations) {
      await runMigration(client, migration);
    }

    console.log("All database migrations completed successfully.");
  } catch (error) {
    console.error("Database migration failed:", error.message);
    throw error;
  } finally {
    if (lockAcquired) {
      try {
        await client.query(
          "SELECT pg_advisory_unlock($1)",
          [MIGRATION_LOCK_ID]
        );
      } catch (error) {
        console.error("Could not release migration lock:", error.message);
      }
    }

    client.release();
  }
}

if (require.main === module) {
  migrate()
    .then(async () => {
      await pool.end();
      process.exit(0);
    })
    .catch(async () => {
      await pool.end();
      process.exit(1);
    });
}

module.exports = {
  migrate
};
