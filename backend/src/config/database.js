
"use strict";

const { Pool } = require("pg");

const databaseUrl = process.env.DATABASE_URL;

const poolConfig = databaseUrl
  ? {
      connectionString: databaseUrl,
      max: Number(process.env.DB_POOL_MAX) || 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
      ...(process.env.DB_SSL === "true"
        ? {
            ssl: {
              rejectUnauthorized: true
            }
          }
        : {})
    }
  : {
      host: process.env.DB_HOST || "localhost",
      port: Number(process.env.DB_PORT) || 5432,
      database: process.env.DB_NAME || "kistisheba",
      user: process.env.DB_USER || "postgres",
      password: process.env.DB_PASSWORD || "",
      max: Number(process.env.DB_POOL_MAX) || 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000
    };

const pool = new Pool(poolConfig);

pool.on("connect", () => {
  console.log("KistiSheba PostgreSQL connection established.");
});

pool.on("error", (error) => {
  console.error(
    "Unexpected PostgreSQL pool error:",
    error.message
  );
});

async function query(text, params = []) {
  return pool.query(text, params);
}

async function getClient() {
  return pool.connect();
}

async function testDatabaseConnection() {
  const client = await pool.connect();

  try {
    const result = await client.query(`
      SELECT
        NOW() AS current_time,
        current_database() AS database_name
    `);

    return {
      connected: true,
      database: result.rows[0].database_name,
      time: result.rows[0].current_time
    };
  } finally {
    client.release();
  }
}

async function closeDatabaseConnection() {
  await pool.end();

  console.log("KistiSheba database connection closed.");
}

module.exports = {
  pool,
  query,
  getClient,
  testDatabaseConnection,
  closeDatabaseConnection
};
