
"use strict";

function successResponse(
  res,
  message = "Request successful.",
  data = null,
  statusCode = 200
) {
  return res.status(statusCode).json({
    success: true,
    message,
    data
  });
}

function errorResponse(
  res,
  message = "Something went wrong.",
  statusCode = 500,
  errors = null
) {
  return res.status(statusCode).json({
    success: false,
    message,
    errors
  });
}

function paginatedResponse({
  res,
  message = "Data retrieved successfully.",
  data = [],
  page = 1,
  limit = 20,
  total = 0,
  statusCode = 200
}) {
  const safePage = Math.max(1, Number(page) || 1);
  const safeLimit = Math.max(1, Number(limit) || 20);
  const safeTotal = Math.max(0, Number(total) || 0);

  return res.status(statusCode).json({
    success: true,
    message,
    data,
    pagination: {
      page: safePage,
      limit: safeLimit,
      total: safeTotal,
      totalPages: Math.ceil(safeTotal / safeLimit),
      hasNextPage: safePage * safeLimit < safeTotal,
      hasPreviousPage: safePage > 1
    }
  });
}

module.exports = {
  successResponse,
  errorResponse,
  paginatedResponse
};
