
"use strict";

const fs = require("fs");
const path = require("path");

const { pool } = require("../config/database");

const MIGRATION_VERSION = "001_initial_schema";
const MIGRATION_FILE = path.join(__dirname, "schema.sql");
const MIGRATION_LOCK_ID = 2026113001;

async function runMigration() {
  const client = await pool.connect();
  let lockAcquired = false;

  try {
    await client.query(
      "SELECT pg_advisory_lock($1)",
      [MIGRATION_LOCK_ID]
    );

    lockAcquired = true;

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        id BIGSERIAL PRIMARY KEY,
        version VARCHAR(150) NOT NULL UNIQUE,
        executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    const existing = await client.query(
      `SELECT version
       FROM schema_migrations
       WHERE version = $1`,
      [MIGRATION_VERSION]
    );

    if (existing.rowCount > 0) {
      console.log("Database migration already completed.");
      return;
    }

    if (!fs.existsSync(MIGRATION_FILE)) {
      throw new Error("Database schema file was not found.");
    }

    const schemaSql = fs.readFileSync(
      MIGRATION_FILE,
      "utf8"
    );

    if (!schemaSql.trim()) {
      throw new Error("Database schema file is empty.");
    }

    await client.query(schemaSql);

    await client.query(
      `INSERT INTO schema_migrations (version)
       VALUES ($1)`,
      [MIGRATION_VERSION]
    );

    console.log(
      "KistiSheba database migration completed successfully."
    );

  } catch (error) {
    console.error(
      "Database migration failed:",
      error.message
    );

    throw error;

  } finally {
    if (lockAcquired) {
      try {
        await client.query(
          "SELECT pg_advisory_unlock($1)",
          [MIGRATION_LOCK_ID]
        );
      } catch (error) {
        console.error("Migration lock release failed.");
      }
    }

    client.release();
  }
}

if (require.main === module) {
  runMigration()
    .then(async () => {
      await pool.end();
    })
    .catch(async () => {
      await pool.end();
      process.exitCode = 1;
    });
}

module.exports = {
  runMigration
};
