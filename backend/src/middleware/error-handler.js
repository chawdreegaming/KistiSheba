
"use strict";

/**
 * Centralized 404 handler.
 * Register after all API routes.
 */
function notFoundHandler(req, res, next) {
  res.status(404).json({
    success: false,
    message: "The requested API endpoint was not found."
  });
}

/**
 * Centralized error handler.
 * Register after notFoundHandler.
 */
function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  const isProduction = process.env.NODE_ENV === "production";

  // Log full error on server, never expose it to clients.
  console.error("[KISTISHEBA ERROR]", {
    method: req.method,
    path: req.originalUrl,
    message: err.message,
    code: err.code,
    stack: isProduction ? undefined : err.stack
  });

  let statusCode = Number(err.status || err.statusCode || 500);

  if (!Number.isInteger(statusCode) || statusCode < 400 || statusCode > 599) {
    statusCode = 500;
  }

  let message = "An unexpected server error occurred.";

  // PostgreSQL unique constraint violation.
  if (err.code === "23505") {
    statusCode = 409;
    message = "This record already exists.";
  }

  // PostgreSQL foreign key violation.
  else if (err.code === "23503") {
    statusCode = 400;
    message = "The requested record is linked to another record.";
  }

  // PostgreSQL check constraint violation.
  else if (err.code === "23514") {
    statusCode = 400;
    message = "The submitted information does not meet the required rules.";
  }

  // PostgreSQL not-null violation.
  else if (err.code === "23502") {
    statusCode = 400;
    message = "A required field is missing.";
  }

  // Invalid JSON request body.
  else if (
    err.type === "entity.parse.failed" ||
    err.status === 400 && err instanceof SyntaxError
  ) {
    statusCode = 400;
    message = "Invalid JSON request body.";
  }

  // Request body too large.
  else if (err.type === "entity.too.large") {
    statusCode = 413;
    message = "Request body is too large.";
  }

  // CORS rejection.
  else if (err.code === "CORS_NOT_ALLOWED") {
    statusCode = 403;
    message = "This origin is not allowed to access the API.";
  }

  // Known application errors.
  else if (err.isOperational === true) {
    statusCode = err.statusCode || 400;
    message = err.message;
  }

  // Do not expose internal server error details.
  if (statusCode >= 500) {
    message = "An unexpected server error occurred.";
  }

  const response = {
    success: false,
    message
  };

  // Additional debugging information only outside production.
  if (!isProduction && statusCode >= 500) {
    response.debug = {
      error: err.message
    };
  }

  return res.status(statusCode).json(response);
}

module.exports = {
  notFoundHandler,
  errorHandler
};
