
"use strict";

const { Pool } = require("pg");

/**
 * Build PostgreSQL SSL configuration.
 */
function getSSLConfig(prefix) {
  const sslEnabled =
    process.env[`${prefix}_DB_SSL`] === "true" ||
    process.env.DB_SSL === "true";

  if (!sslEnabled) {
    return undefined;
  }

  return {
    rejectUnauthorized: true
  };
}

/**
 * Create a PostgreSQL connection pool.
 */
function createPool(options) {
  const {
    name,
    connectionString,
    prefix,
    allowLegacy = false
  } = options;

  let config;

  if (connectionString) {
    config = {
      connectionString,
      max: Number(process.env[`${prefix}_DB_POOL_MAX`]) || 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
      application_name: `KistiSheba-${name}`,
      ...(getSSLConfig(prefix)
        ? { ssl: getSSLConfig(prefix) }
        : {})
    };
  } else if (allowLegacy) {
    config = {
      host: process.env.DB_HOST || "localhost",
      port: Number(process.env.DB_PORT) || 5432,
      database: process.env.DB_NAME || "kistisheba",
      user: process.env.DB_USER || "postgres",
      password: process.env.DB_PASSWORD || "",
      max: Number(process.env.DB_POOL_MAX) || 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
      application_name: `KistiSheba-${name}`,
      ...(getSSLConfig(prefix)
        ? { ssl: getSSLConfig(prefix) }
        : {})
    };
  } else {
    return null;
  }

  const pool = new Pool(config);

  pool.on("connect", () => {
    console.log(`[DATABASE] ${name} connection established.`);
  });

  pool.on("error", (error) => {
    console.error(
      `[DATABASE] ${name} pool error:`,
      error.message
    );
  });

  return pool;
}

// ==========================================
// 1. APPLICATION DATABASE
// ==========================================

const appPool = createPool({
  name: "Application",
  prefix: "APP",
  connectionString:
    process.env.APP_DATABASE_URL ||
    process.env.DATABASE_URL,
  allowLegacy: true
});

// ==========================================
// 2. SUPER ADMIN DATABASE
// ==========================================

const adminPool = createPool({
  name: "Super Admin",
  prefix: "ADMIN",
  connectionString: process.env.ADMIN_DATABASE_URL
});

// ==========================================
// 3. MIGRATION DATABASE
// ==========================================

const migrationPool = createPool({
  name: "Migration",
  prefix: "MIGRATION",
  connectionString: process.env.MIGRATION_DATABASE_URL
});

/**
 * Get a required database pool.
 */
function requirePool(selectedPool, name) {
  if (!selectedPool) {
    throw new Error(
      `${name} database connection is not configured. ` +
      "Check your environment variables."
    );
  }

  return selectedPool;
}

// ==========================================
// APPLICATION DATABASE METHODS
// ==========================================

async function query(text, params = []) {
  return requirePool(appPool, "Application").query(
    text,
    params
  );
}

async function getClient() {
  return requirePool(appPool, "Application").connect();
}

// ==========================================
// SUPER ADMIN DATABASE METHODS
// ==========================================

async function adminQuery(text, params = []) {
  return requirePool(adminPool, "Super Admin").query(
    text,
    params
  );
}

async function getAdminClient() {
  return requirePool(adminPool, "Super Admin").connect();
}

// ==========================================
// MIGRATION DATABASE METHODS
// ==========================================

async function migrationQuery(text, params = []) {
  return requirePool(migrationPool, "Migration").query(
    text,
    params
  );
}

async function getMigrationClient() {
  return requirePool(migrationPool, "Migration").connect();
}

// ==========================================
// CONNECTION TESTS
// ==========================================

async function testPoolConnection(selectedPool, name) {
  const pool = requirePool(selectedPool, name);
  const client = await pool.connect();

  try {
    const result = await client.query(`
      SELECT
        NOW() AS current_time,
        current_database() AS database_name,
        current_user AS database_user
    `);

    return {
      connected: true,
      connection: name,
      database: result.rows[0].database_name,
      databaseUser: result.rows[0].database_user,
      time: result.rows[0].current_time
    };
  } finally {
    client.release();
  }
}

async function testDatabaseConnection() {
  return testPoolConnection(
    appPool,
    "Application"
  );
}

async function testAdminDatabaseConnection() {
  return testPoolConnection(
    adminPool,
    "Super Admin"
  );
}

async function testMigrationDatabaseConnection() {
  return testPoolConnection(
    migrationPool,
    "Migration"
  );
}

// ==========================================
// CLOSE CONNECTIONS
// ==========================================

async function closeDatabaseConnection() {
  const pools = [
    appPool,
    adminPool,
    migrationPool
  ].filter(Boolean);

  await Promise.all(
    pools.map((selectedPool) => selectedPool.end())
  );

  console.log("[DATABASE] All connections closed.");
}

// ==========================================
// EXPORTS
// ==========================================

module.exports = {
  // Application connection
  pool: appPool,
  query,
  getClient,
  testDatabaseConnection,

  // Super Admin connection
  adminPool,
  adminQuery,
  getAdminClient,
  testAdminDatabaseConnection,

  // Migration connection
  migrationPool,
  migrationQuery,
  getMigrationClient,
  testMigrationDatabaseConnection,

  // Shutdown
  closeDatabaseConnection
};
