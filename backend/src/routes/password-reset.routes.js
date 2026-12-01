
"use strict";

const express = require("express");
const rateLimit = require("express-rate-limit");

const {
  submitPasswordResetRequest
} = require("../services/password-reset-request.service");

const router = express.Router();

/*
=====================================================
RATE LIMITER
=====================================================
*/

const passwordResetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,

  message: {
    success: false,
    message:
      "Too many password reset attempts. Please try again after 15 minutes."
  },

  handler(req, res, next, options) {
    res.set("Cache-Control", "no-store");

    return res.status(options.statusCode).json(
      options.message
    );
  }
});

/*
=====================================================
RESPONSE HELPER
=====================================================
*/

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

/*
=====================================================
POST /api/password-reset/request

PUBLIC ENDPOINT

Request body:
{
  "userId": "KS-USER-12345",
  "phone": "01XXXXXXXXX"
}

No authentication required.
=====================================================
*/

router.post(
  "/request",
  passwordResetLimiter,
  async (req, res) => {
    res.set("Cache-Control", "no-store, private");
    res.set("Pragma", "no-cache");

    try {
      const userId =
        typeof req.body?.userId === "string"
          ? req.body.userId.trim()
          : "";

      const phone =
        typeof req.body?.phone === "string"
          ? req.body.phone.trim()
          : "";

      // Basic input validation.
      if (
        !userId ||
        !phone ||
        userId.length > 60 ||
        phone.length > 25
      ) {
        return sendError(
          res,
          400,
          "Please enter your User ID and registered phone number."
        );
      }

      const result = await submitPasswordResetRequest({
        userId,
        phone,
        ipAddress: req.ip || null
      });

      /*
       * Do not reveal whether:
       * - User ID exists.
       * - Phone number matches.
       * - A pending request already exists.
       *
       * Invalid details do not create a database request.
       */
      if (!result.success) {
        return res.status(200).json({
          success: true,
          message:
            "If the submitted User ID and phone number are valid, your request will be sent to Super Admin for review."
        });
      }

      return res.status(200).json({
        success: true,
        message: result.message
      });

    } catch (error) {
      // Never log the submitted User ID or phone number.
      console.error(
        "[PASSWORD RESET REQUEST] Submission failed:",
        error.message
      );

      return sendError(
        res,
        500,
        "Unable to submit your password reset request. Please try again later."
      );
    }
  }
);

module.exports = router;
