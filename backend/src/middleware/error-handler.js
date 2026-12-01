
"use strict";

/**
 * Centralized 404 handler.
 * Register after all API routes.
 */
function notFoundHandler(req, res, next) {
  return res.status(404).json({
    success: false,
    message: "The requested API endpoint was not found."
  });
}


/**
 * Check whether a status code is a valid HTTP error.
 */
function isValidErrorStatus(value) {
  const status = Number(value);

  return (
    Number.isInteger(status) &&
    status >= 400 &&
    status <= 599
  );
}


/**
 * Centralized error handler.
 * Register after notFoundHandler.
 */
function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  const isProduction =
    process.env.NODE_ENV === "production";

  const safeError = err || new Error(
    "Unknown server error."
  );

  // ----------------------------------------
  // 1. Server-side error logging
  // ----------------------------------------

  console.error("[KISTISHEBA ERROR]", {
    method: req.method,
    path: req.originalUrl,
    message: safeError.message,
    code: safeError.code,
    statusCode:
      safeError.statusCode || safeError.status,
    stack: isProduction
      ? undefined
      : safeError.stack
  });


  // ----------------------------------------
  // 2. Default response
  // ----------------------------------------

  let statusCode = 500;

  let message =
    "An unexpected server error occurred.";


  // ----------------------------------------
  // 3. PostgreSQL errors
  // ----------------------------------------

  if (safeError.code === "23505") {
    statusCode = 409;
    message = "This record already exists.";
  }

  else if (safeError.code === "23503") {
    statusCode = 400;
    message =
      "The requested record is linked to another record.";
  }

  else if (safeError.code === "23514") {
    statusCode = 400;
    message =
      "The submitted information does not meet the required rules.";
  }

  else if (safeError.code === "23502") {
    statusCode = 400;
    message = "A required field is missing.";
  }

  else if (safeError.code === "22P02") {
    statusCode = 400;
    message = "Invalid data format.";
  }

  else if (safeError.code === "22003") {
    statusCode = 400;
    message = "The submitted number is outside the allowed range.";
  }

  else if (safeError.code === "40001") {
    statusCode = 409;
    message =
      "The request conflicted with another database operation. Please try again.";
  }

  else if (safeError.code === "40P01") {
    statusCode = 409;
    message =
      "A database operation conflicted with another operation. Please try again.";
  }


  // ----------------------------------------
  // 4. Express body parser errors
  // ----------------------------------------

  else if (
    safeError.type === "entity.parse.failed" ||
    (
      safeError.status === 400 &&
      safeError instanceof SyntaxError
    )
  ) {
    statusCode = 400;
    message = "Invalid JSON request body.";
  }

  else if (
    safeError.type === "entity.too.large"
  ) {
    statusCode = 413;
    message = "Request body is too large.";
  }


  // ----------------------------------------
  // 5. CORS errors
  // ----------------------------------------

  else if (
    safeError.code === "CORS_NOT_ALLOWED"
  ) {
    statusCode = 403;
    message =
      "This origin is not allowed to access the API.";
  }


  // ----------------------------------------
  // 6. Known application errors
  // ----------------------------------------

  else {
    const applicationStatus =
      safeError.statusCode || safeError.status;

    if (
      safeError.isOperational === true &&
      isValidErrorStatus(applicationStatus)
    ) {
      statusCode = Number(applicationStatus);

      message =
        typeof safeError.message === "string" &&
        safeError.message.trim()
          ? safeError.message
          : "The request could not be completed.";
    }

    // Support custom application errors that have
    // a valid 4xx statusCode but do not yet define
    // isOperational.
    else if (
      isValidErrorStatus(applicationStatus) &&
      Number(applicationStatus) < 500 &&
      (
        safeError.name === "CustomerServiceError" ||
        safeError.name === "InstallmentSaleError"
      )
    ) {
      statusCode = Number(applicationStatus);

      message =
        typeof safeError.message === "string" &&
        safeError.message.trim()
          ? safeError.message
          : "The request could not be completed.";
    }
  }


  // ----------------------------------------
  // 7. Never expose internal 5xx errors
  // ----------------------------------------

  if (statusCode >= 500) {
    statusCode = 500;

    message =
      "An unexpected server error occurred.";
  }


  // ----------------------------------------
  // 8. Build response
  // ----------------------------------------

  const response = {
    success: false,
    message
  };


  // Development-only debugging information.
  if (!isProduction && statusCode >= 500) {
    response.debug = {
      error: safeError.message,
      code: safeError.code || null
    };
  }


  // ----------------------------------------
  // 9. Send response
  // ----------------------------------------

  return res.status(statusCode).json(response);
}


module.exports = {
  notFoundHandler,
  errorHandler
};
