
"use strict";

// Load environment variables first.
require("dotenv").config();

const app = require("./config/app");

const {
  testDatabaseConnection,
  closeDatabaseConnection
} = require("./config/database");

const {
  validateJwtSecret
} = require("./config/security");

const PORT = Number(process.env.PORT) || 5000;
const HOST = process.env.HOST || "0.0.0.0";

let server;
let isShuttingDown = false;

/**
 * Basic API health endpoint.
 *
 * This confirms that the server is responding.
 * It does not expose database credentials or secrets.
 */
app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "KistiSheba API is running.",
    service: "KistiSheba Backend",
    environment: process.env.NODE_ENV || "development",
    timestamp: new Date().toISOString()
  });
});

/**
 * Start the application.
 */
async function startServer() {
  try {
    // Validate JWT secret before accepting requests.
    validateJwtSecret();

    // Verify PostgreSQL connectivity.
    const database = await testDatabaseConnection();

    console.log(
      `[DATABASE] Connected to: ${database.database}`
    );

    // Start Express server.
    server = app.listen(PORT, HOST, () => {
      console.log("==================================");
      console.log("KISTISHEBA BACKEND STARTED");
      console.log("==================================");
      console.log(`Environment: ${process.env.NODE_ENV || "development"}`);
      console.log(`Host: ${HOST}`);
      console.log(`Port: ${PORT}`);
      console.log(`Health: http://localhost:${PORT}/api/health`);
      console.log("==================================");
    });

    server.on("error", (error) => {
      console.error("[SERVER ERROR]", error.message);
      process.exitCode = 1;
    });

  } catch (error) {
    console.error("[STARTUP ERROR]", error.message);

    try {
      await closeDatabaseConnection();
    } catch (databaseError) {
      console.error(
        "[DATABASE SHUTDOWN ERROR]",
        databaseError.message
      );
    }

    process.exitCode = 1;
  }
}

/**
 * Gracefully shut down the server.
 */
async function shutdown(signal) {
  if (isShuttingDown) {
    return;
  }

  isShuttingDown = true;

  console.log(`[SHUTDOWN] Received ${signal}.`);

  try {
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((error) => {
          if (error) {
            reject(error);
          } else {
            resolve();
          }
        });
      });
    }

    await closeDatabaseConnection();

    console.log("[SHUTDOWN] KistiSheba stopped safely.");

  } catch (error) {
    console.error("[SHUTDOWN ERROR]", error.message);
    process.exitCode = 1;
  }
}

process.on("SIGTERM", () => {
  shutdown("SIGTERM");
});

process.on("SIGINT", () => {
  shutdown("SIGINT");
});

process.on("unhandledRejection", (reason) => {
  console.error("[UNHANDLED REJECTION]", reason);

  shutdown("UNHANDLED_REJECTION");
});

process.on("uncaughtException", (error) => {
  console.error("[UNCAUGHT EXCEPTION]", error);

  shutdown("UNCAUGHT_EXCEPTION")
    .finally(() => {
      process.exit(1);
    });
});

// Start backend.
startServer();
