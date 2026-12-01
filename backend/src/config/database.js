
"use strict";

const { Pool } = require("pg");

// ==========================================
// EXPECTED DATABASE LOGIN ROLES
// ==========================================

const EXPECTED_ROLES = Object.freeze({
  application: "kistisheba_app_login",
  admin: "kistisheba_admin_login",
  migration: "kistisheba_migrator_login"
});

// ==========================================
// SSL CONFIGURATION
// ==========================================

function getSSLConfig(prefix) {
  const sslEnabled =
    process.env[`${prefix}_DB_SSL`] === "true";

  if (!sslEnabled) {
    return undefined;
  }

  return {
    rejectUnauthorized: true
  };
}

// ==========================================
// ENVIRONMENT VALIDATION
// ==========================================

function getRequiredConnectionString(variableName) {
  const value = process.env[variableName];

  if (
    typeof value !== "string" ||
    !value.trim()
  ) {
    throw new Error(
      `${variableName} is required. ` +
      "A dedicated PostgreSQL login URL must be configured."
    );
  }

  return value.trim();
}

// ==========================================
// CREATE CONNECTION POOL
// ==========================================

function createPool({
  name,
  prefix,
  connectionVariable,
  expectedRole,
  maxConnections
}) {
  const connectionString =
    getRequiredConnectionString(connectionVariable);

  const ssl = getSSLConfig(prefix);

  const pool = new Pool({
    connectionString,

    max:
      Number(process.env[`${prefix}_DB_POOL_MAX`]) ||
      maxConnections,

    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,

    application_name: `KistiSheba-${name}`,

    ...(ssl ? { ssl } : {})
  });

  pool.on("connect", () => {
    console.log(
      `[DATABASE] ${name} connection established.`
    );
  });

  pool.on("error", (error) => {
    console.error(
      `[DATABASE] ${name} pool error:`,
      error.message
    );
  });

  return {
    pool,
    expectedRole,
    name
  };
}

// ==========================================
// 1. APPLICATION DATABASE
// ==========================================

const applicationDatabase = createPool({
  name: "Application",
  prefix: "APP",
  connectionVariable: "APP_DATABASE_URL",
  expectedRole: EXPECTED_ROLES.application,
  maxConnections: 10
});

// ==========================================
// 2. SUPER ADMIN DATABASE
// ==========================================

const adminDatabase = createPool({
  name: "Super Admin",
  prefix: "ADMIN",
  connectionVariable: "ADMIN_DATABASE_URL",
  expectedRole: EXPECTED_ROLES.admin,
  maxConnections: 5
});

// ==========================================
// 3. MIGRATION DATABASE
// ==========================================

const migrationDatabase = createPool({
  name: "Migration",
  prefix: "MIGRATION",
  connectionVariable: "MIGRATION_DATABASE_URL",
  expectedRole: EXPECTED_ROLES.migration,
  maxConnections: 2
});

// ==========================================
// VERIFY ACTUAL DATABASE LOGIN
// ==========================================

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

  const actualRole = result.rows[0].session_user;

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

// ==========================================
// GET VERIFIED CLIENT
// ==========================================

async function getVerifiedClient(database) {
  const client = await database.pool.connect();

  try {
    await verifyDatabaseRole(
      client,
      database.expectedRole,
      database.name
    );

    return client;
  } catch (error) {
    // Destroy a connection with an unexpected login role.
    client.release(true);
    throw error;
  }
}

// ==========================================
// SAFE QUERY HELPER
// ==========================================

async function executeQuery(
  database,
  sql,
  params = []
) {
  const client = await getVerifiedClient(database);

  try {
    return await client.query(sql, params);
  } finally {
    client.release();
  }
}

// ==========================================
// APPLICATION DATABASE METHODS
// ==========================================

async function query(sql, params = []) {
  return executeQuery(
    applicationDatabase,
    sql,
    params
  );
}

async function getClient() {
  return getVerifiedClient(applicationDatabase);
}

// ==========================================
// SUPER ADMIN DATABASE METHODS
// ==========================================

async function adminQuery(sql, params = []) {
  return executeQuery(
    adminDatabase,
    sql,
    params
  );
}

async function getAdminClient() {
  return getVerifiedClient(adminDatabase);
}

// ==========================================
// MIGRATION DATABASE METHODS
// ==========================================

async function migrationQuery(sql, params = []) {
  return executeQuery(
    migrationDatabase,
    sql,
    params
  );
}

async function getMigrationClient() {
  return getVerifiedClient(migrationDatabase);
}

// ==========================================
// CONNECTION TEST
// ==========================================

async function testPoolConnection(database) {
  const client = await getVerifiedClient(database);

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
  return testPoolConnection(applicationDatabase);
}

async function testAdminDatabaseConnection() {
  return testPoolConnection(adminDatabase);
}

async function testMigrationDatabaseConnection() {
  return testPoolConnection(migrationDatabase);
}

// ==========================================
// CLOSE ALL CONNECTIONS
// ==========================================

async function closeDatabaseConnection() {
  const databases = [
    applicationDatabase,
    adminDatabase,
    migrationDatabase
  ];

  await Promise.all(
    databases.map(({ pool }) => pool.end())
  );

  console.log(
    "[DATABASE] All connections closed."
  );
}

// ==========================================
// EXPORTS
// ==========================================

module.exports = {
  // Expected role names
  EXPECTED_ROLES,

  // Application
  pool: applicationDatabase.pool,
  query,
  getClient,
  testDatabaseConnection,

  // Super Admin
  adminPool: adminDatabase.pool,
  adminQuery,
  getAdminClient,
  testAdminDatabaseConnection,

  // Migration
  migrationPool: migrationDatabase.pool,
  migrationQuery,
  getMigrationClient,
  testMigrationDatabaseConnection,

  // Shutdown
  closeDatabaseConnection
};
