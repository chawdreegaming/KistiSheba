
"use strict";

/**
 * Standard success response
 */
function successResponse(
  res,
  message = "Request successful",
  data = null,
  statusCode = 200
) {
  return res.status(statusCode).json({
    success: true,
    message,
    data
  });
}

/**
 * Standard error response
 */
function errorResponse(
  res,
  message = "Something went wrong",
  statusCode = 500,
  errors = null
) {
  const response = {
    success: false,
    message
  };

  if (errors !== null) {
    response.errors = errors;
  }

  return res.status(statusCode).json(response);
}

/**
 * Standard pagination response
 */
function paginatedResponse(
  res,
  message,
  data,
  pagination,
  statusCode = 200
) {
  return res.status(statusCode).json({
    success: true,
    message,
    data,
    pagination: {
      page: pagination.page,
      limit: pagination.limit,
      total: pagination.total,
      totalPages: Math.ceil(
        pagination.total / pagination.limit
      )
    }
  });
}

module.exports = {
  successResponse,
  errorResponse,
  paginatedResponse
};
