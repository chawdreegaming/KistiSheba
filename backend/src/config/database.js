
"use strict";

const { Pool } = require("pg");

// ==================================================
// 1. EXPECTED DATABASE LOGIN ROLES
// ==================================================

const EXPECTED_ROLES = Object.freeze({
  application: "kistisheba_app_login",
  admin: "kistisheba_admin_login",
  migration: "kistisheba_migrator_login"
});

// ==================================================
// 2. DATABASE DEFINITIONS
// ==================================================

const DATABASE_CONFIGS = Object.freeze({
  application: {
    name: "Application",
    prefix: "APP",
    connectionVariable: "APP_DATABASE_URL",
    expectedRole: EXPECTED_ROLES.application,
    maxConnections: 10
  },

  admin: {
    name: "Super Admin",
    prefix: "ADMIN",
    connectionVariable: "ADMIN_DATABASE_URL",
    expectedRole: EXPECTED_ROLES.admin,
    maxConnections: 5
  },

  migration: {
    name: "Migration",
    prefix: "MIGRATION",
    connectionVariable: "MIGRATION_DATABASE_URL",
    expectedRole: EXPECTED_ROLES.migration,
    maxConnections: 2
  }
});

// ==================================================
// 3. LAZY DATABASE POOLS
// ==================================================

const databaseInstances = {
  application: null,
  admin: null,
  migration: null
};

let isShuttingDown = false;

function getRequiredConnectionString(variableName) {
  const value = process.env[variableName];

  if (
    typeof value !== "string" ||
    !value.trim()
  ) {
    throw new Error(
      `${variableName} is required. ` +
      "Configure the dedicated PostgreSQL login URL."
    );
  }

  return value.trim();
}

function getSSLConfig(prefix) {
  const enabled =
    String(process.env[`${prefix}_DB_SSL`] || "")
      .trim()
      .toLowerCase() === "true";

  if (!enabled) {
    return undefined;
  }

  return {
    rejectUnauthorized: true
  };
}

function getPoolMax(prefix, fallback) {
  const value = Number(
    process.env[`${prefix}_DB_POOL_MAX`]
  );

  if (
    !Number.isInteger(value) ||
    value < 1 ||
    value > 50
  ) {
    return fallback;
  }

  return value;
}

// ==================================================
// 4. CREATE DATABASE POOL ONLY WHEN NEEDED
// ==================================================

function getDatabase(type) {
  if (isShuttingDown) {
    throw new Error(
      "Database connections are shutting down."
    );
  }

  const config = DATABASE_CONFIGS[type];

  if (!config) {
    throw new Error(
      `Unknown database connection type: ${type}`
    );
  }

  // Reuse an already-created pool.
  if (databaseInstances[type]) {
    return databaseInstances[type];
  }

  const connectionString =
    getRequiredConnectionString(
      config.connectionVariable
    );

  const ssl = getSSLConfig(config.prefix);

  const pool = new Pool({
    connectionString,

    max: getPoolMax(
      config.prefix,
      config.maxConnections
    ),

    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,

    application_name: `KistiSheba-${config.name}`,

    ...(ssl ? { ssl } : {})
  });

  pool.on("connect", () => {
    console.log(
      `[DATABASE] ${config.name} connection established.`
    );
  });

  pool.on("error", (error) => {
    console.error(
      `[DATABASE] ${config.name} pool error:`,
      error.message
    );
  });

  const instance = {
    pool,
    name: config.name,
    expectedRole: config.expectedRole,
    connectionVariable: config.connectionVariable
  };

  databaseInstances[type] = instance;

  return instance;
}

// ==================================================
// 5. VERIFY DATABASE LOGIN ROLE
// ==================================================

async function verifyDatabaseRole(
  client,
  expectedRole,
  connectionName
) {
  const result = await client.query(`
    SELECT
      SESSION_USER AS session_user,
      CURRENT_USER AS current_user,
      current_database() AS database_name
  `);

  const actualRole =
    result.rows[0]?.session_user;

  if (actualRole !== expectedRole) {
    throw new Error(
      `${connectionName} database role mismatch. ` +
      `Expected ${expectedRole}, received ${actualRole}.`
    );
  }

  return {
    database: result.rows[0].database_name,
    sessionUser: actualRole,
    currentUser: result.rows[0].current_user
  };
}

// ==================================================
// 6. GET VERIFIED DATABASE CLIENT
// ==================================================

async function getVerifiedClient(type) {
  const database = getDatabase(type);

  const client = await database.pool.connect();

  try {
    await verifyDatabaseRole(
      client,
      database.expectedRole,
      database.name
    );

    return client;

  } catch (error) {
    // Destroy unexpected or invalid connection.
    client.release(true);
    throw error;
  }
}

// ==================================================
// 7. SAFE QUERY EXECUTION
// ==================================================

async function executeQuery(
  type,
  sql,
  params = []
) {
  if (
    typeof sql !== "string" ||
    !sql.trim()
  ) {
    throw new Error(
      "A valid SQL query is required."
    );
  }

  if (!Array.isArray(params)) {
    throw new Error(
      "SQL query parameters must be an array."
    );
  }

  const client = await getVerifiedClient(type);

  try {
    return await client.query(sql, params);

  } finally {
    client.release();
  }
}

// ==================================================
// 8. APPLICATION DATABASE
// ==================================================

async function query(sql, params = []) {
  return executeQuery(
    "application",
    sql,
    params
  );
}

async function getClient() {
  return getVerifiedClient("application");
}

// ==================================================
// 9. SUPER ADMIN DATABASE
// ==================================================

async function adminQuery(sql, params = []) {
  return executeQuery(
    "admin",
    sql,
    params
  );
}

async function getAdminClient() {
  return getVerifiedClient("admin");
}

// ==================================================
// 10. MIGRATION DATABASE
// ==================================================

async function migrationQuery(sql, params = []) {
  return executeQuery(
    "migration",
    sql,
    params
  );
}

async function getMigrationClient() {
  return getVerifiedClient("migration");
}

// ==================================================
// 11. DATABASE CONNECTION TEST
// ==================================================

async function testPoolConnection(type) {
  const database = getDatabase(type);

  const client = await getVerifiedClient(type);

  try {
    const result = await client.query(`
      SELECT
        NOW() AS current_time,
        current_database() AS database_name,
        SESSION_USER AS database_user,
        CURRENT_USER AS current_user
    `);

    return {
      connected: true,
      connection: database.name,
      database: result.rows[0].database_name,
      databaseUser: result.rows[0].database_user,
      currentUser: result.rows[0].current_user,
      time: result.rows[0].current_time
    };

  } finally {
    client.release();
  }
}

async function testDatabaseConnection() {
  return testPoolConnection("application");
}

async function testAdminDatabaseConnection() {
  return testPoolConnection("admin");
}

async function testMigrationDatabaseConnection() {
  return testPoolConnection("migration");
}

// ==================================================
// 12. SAFE POOL COMPATIBILITY WRAPPERS
// ==================================================

// Existing modules that call pool.query() continue
// to use verified database connections.
// Raw pg Pool instances are never exported.

const pool = Object.freeze({
  query(sql, params = []) {
    return query(sql, params);
  },

  connect() {
    return getClient();
  }
});

const adminPool = Object.freeze({
  query(sql, params = []) {
    return adminQuery(sql, params);
  },

  connect() {
    return getAdminClient();
  }
});

const migrationPool = Object.freeze({
  query(sql, params = []) {
    return migrationQuery(sql, params);
  },

  connect() {
    return getMigrationClient();
  }
});

// ==================================================
// 13. CLOSE DATABASE CONNECTIONS
// ==================================================

async function closeDatabaseConnection() {
  if (isShuttingDown) {
    return;
  }

  isShuttingDown = true;

  const pools = Object.values(databaseInstances)
    .filter(Boolean)
    .map((database) => database.pool);

  const results = await Promise.allSettled(
    pools.map((databasePool) => databasePool.end())
  );

  const failures = results.filter(
    (result) => result.status === "rejected"
  );

  if (failures.length > 0) {
    console.error(
      "[DATABASE] Some connections could not close:",
      failures.length
    );

    throw new Error(
      "One or more database pools failed to close."
    );
  }

  console.log(
    "[DATABASE] All initialized connections closed."
  );
}

// ==================================================
// 14. EXPORTS
// ==================================================

module.exports = {
  EXPECTED_ROLES,

  // Application
  pool,
  query,
  getClient,
  testDatabaseConnection,

  // Super Admin
  adminPool,
  adminQuery,
  getAdminClient,
  testAdminDatabaseConnection,

  // Migration
  migrationPool,
  migrationQuery,
  getMigrationClient,
  testMigrationDatabaseConnection,

  // Shutdown
  closeDatabaseConnection
};
