
"use strict";

// ==========================================
// 1. LOAD ENVIRONMENT VARIABLES
// ==========================================

require("dotenv").config();

const app = require("./config/app");

const {
  testDatabaseConnection,
  closeDatabaseConnection
} = require("./config/database");

const {
  validateJwtSecret
} = require("./config/security");


// ==========================================
// 2. IMPORT API ROUTES
// ==========================================

const authRoutes = require("./routes/auth.routes");

const passwordManagementRoutes = require(
  "./routes/password-management.routes"
);

const showroomApplicationRoutes = require(
  "./routes/showroom-application.routes"
);

const staffRoutes = require("./routes/staff.routes");

const customerRoutes = require("./routes/customer.routes");

const installmentSaleRoutes = require(
  "./routes/installment-sale.routes"
);


// ==========================================
// 3. IMPORT ERROR HANDLERS
// ==========================================

const {
  notFoundHandler,
  errorHandler
} = require("./middleware/error-handler");


// ==========================================
// 4. SERVER CONFIGURATION
// ==========================================

const PORT = Number(process.env.PORT) || 5000;

const HOST = process.env.HOST || "0.0.0.0";

let server;

let isShuttingDown = false;


// ==========================================
// 5. HEALTH CHECK
// ==========================================

app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "KistiSheba API is running.",
    service: "KistiSheba Backend",
    environment: process.env.NODE_ENV || "development",
    timestamp: new Date().toISOString()
  });
});


// ==========================================
// 6. AUTHENTICATION ROUTES
// ==========================================

// User login, current account and password changes.
app.use("/api/auth", authRoutes);


// ==========================================
// 7. PASSWORD MANAGEMENT ROUTES
// ==========================================

// Super Admin creates temporary password for Owner.
// Owner creates temporary password for Staff/Customer.
//
// No OTP is used for password setup or reset.

app.use(
  "/api/password-management",
  passwordManagementRoutes
);


// ==========================================
// 8. SHOWROOM APPLICATION ROUTES
// ==========================================

// Public application submission.
// Super Admin reviews and approves applications.

app.use(
  "/api/showroom-applications",
  showroomApplicationRoutes
);


// ==========================================
// 9. STAFF MANAGEMENT ROUTES
// ==========================================

// Owner creates Staff and manages permissions/status.

app.use("/api/staff", staffRoutes);


// ==========================================
// 10. CUSTOMER MANAGEMENT ROUTES
// ==========================================

// Customer search and customer profile.

app.use("/api/customers", customerRoutes);


// ==========================================
// 11. INSTALLMENT SALES ROUTES
// ==========================================

// Create installment sales.

app.use(
  "/api/installment-sales",
  installmentSaleRoutes
);


// ==========================================
// 12. NOT FOUND HANDLER
// ==========================================

app.use(notFoundHandler);


// ==========================================
// 13. CENTRAL ERROR HANDLER
// ==========================================

app.use(errorHandler);


// ==========================================
// 14. START SERVER
// ==========================================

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

      console.log(
        `Environment: ${process.env.NODE_ENV || "development"}`
      );

      console.log(`Host: ${HOST}`);
      console.log(`Port: ${PORT}`);

      console.log(
        `Health: http://localhost:${PORT}/api/health`
      );

      console.log("==================================");
      console.log("REGISTERED API ROUTES");
      console.log("==================================");

      console.log("POST /api/auth/login");
      console.log("GET  /api/auth/me");
      console.log("POST /api/auth/change-password");

      console.log(
        "POST /api/password-management/owner/:ownerId"
      );

      console.log(
        "POST /api/password-management/user/:userId"
      );

      console.log("POST /api/showroom-applications");
      console.log("GET  /api/showroom-applications");

      console.log("POST /api/staff");
      console.log("GET  /api/staff");

      console.log("GET  /api/customers/search");
      console.log("GET  /api/customers/:customerId");

      console.log("POST /api/installment-sales");

      console.log("==================================");
    });

    server.on("error", (error) => {
      console.error("[SERVER ERROR]", error.message);

      process.exitCode = 1;

      shutdown("SERVER_ERROR");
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


// ==========================================
// 15. GRACEFUL SHUTDOWN
// ==========================================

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


// ==========================================
// 16. PROCESS SIGNAL HANDLERS
// ==========================================

process.on("SIGTERM", () => {
  shutdown("SIGTERM");
});

process.on("SIGINT", () => {
  shutdown("SIGINT");
});


// ==========================================
// 17. UNHANDLED REJECTION
// ==========================================

process.on("unhandledRejection", (reason) => {
  console.error("[UNHANDLED REJECTION]", reason);

  shutdown("UNHANDLED_REJECTION");
});


// ==========================================
// 18. UNCAUGHT EXCEPTION
// ==========================================

process.on("uncaughtException", (error) => {
  console.error("[UNCAUGHT EXCEPTION]", error);

  shutdown("UNCAUGHT_EXCEPTION")
    .finally(() => {
      process.exit(1);
    });
});


// ==========================================
// 19. START APPLICATION
// ==========================================

startServer();
