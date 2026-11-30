
"use strict";

require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const compression = require("compression");
const rateLimit = require("express-rate-limit");

const authRoutes = require("./routes/auth.routes");
const accountRoutes = require("./routes/account.routes");
const showroomRoutes = require("./routes/showroom.routes");
const branchRoutes = require("./routes/branch.routes");
const staffRoutes = require("./routes/staff.routes");

const app = express();

const PORT = Number(process.env.PORT) || 5000;
const NODE_ENV = process.env.NODE_ENV || "development";

app.disable("x-powered-by");

app.use(helmet());

app.use(cors({
  origin: process.env.CORS_ORIGIN
    ? process.env.CORS_ORIGIN.split(",").map(item => item.trim())
    : true,
  credentials: true
}));

app.use(compression());

app.use(express.json({
  limit: "1mb"
}));

app.use(express.urlencoded({
  extended: true,
  limit: "1mb"
}));

// API Rate Limiting
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many requests. Please try again later."
  }
});

app.use("/api", apiLimiter);

// Authentication APIs
app.use("/api/auth", authRoutes);

// Account APIs
app.use("/api/account", accountRoutes);

// Showroom APIs
app.use("/api/showroom", showroomRoutes);

// Branch Management APIs
app.use("/api/branches", branchRoutes);

// Staff Management APIs
app.use("/api/staff", staffRoutes);

// Main server status
app.get("/", (req, res) => {
  res.json({
    success: true,
    name: "KistiSheba API",
    message: "KistiSheba Backend is running",
    environment: NODE_ENV
  });
});

// API health check
app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "KistiSheba API is healthy",
    timestamp: new Date().toISOString()
  });
});

// API 404 handler
app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found"
  });
});

// General error handler
app.use((err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }

  console.error("Server Error:", err);

  const statusCode = Number(err.statusCode) || 500;

  res.status(statusCode).json({
    success: false,
    message: NODE_ENV === "production"
      ? "Internal server error"
      : err.message || "Something went wrong"
  });
});

// Start server
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`KistiSheba API running on port ${PORT}`);
    console.log(`Environment: ${NODE_ENV}`);
  });
}

module.exports = app;
