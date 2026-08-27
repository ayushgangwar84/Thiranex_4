/**
 * routes/auth.js
 * --------------
 * Authentication-related API routes.
 *
 * Rate limiting is applied to login and registration endpoints to slow
 * down brute-force and automated account-creation attempts. Limits are
 * IP-based; see authController.js for the additional per-account
 * temporary cool-down applied after repeated failed password attempts.
 */

const express = require('express');
const rateLimit = require('express-rate-limit');

const authController = require('../controllers/authController');
const { requireAuth, requireTwoFactorPending } = require('../middleware/auth');

const router = express.Router();

const RATE_LIMIT_WINDOW_MS =
  (parseInt(process.env.LOGIN_RATE_LIMIT_WINDOW_MIN, 10) || 15) * 60 * 1000;
const RATE_LIMIT_MAX = parseInt(process.env.LOGIN_RATE_LIMIT_MAX, 10) || 10;

// Applied to login + 2FA verification: limits brute-force guessing per IP.
const loginLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts from this device. Please try again later.' },
});

// Slightly looser limit for registration (still prevents mass account creation).
const registerLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: RATE_LIMIT_MAX * 2,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts from this device. Please try again later.' },
});

// --- Public routes ---
router.post('/register', registerLimiter, authController.register);
router.post('/login', loginLimiter, authController.login);
router.post('/verify-2fa', loginLimiter, requireTwoFactorPending, authController.verifyTwoFactorLogin);
router.get('/session', authController.getSessionStatus);
router.post('/logout', authController.logout);

// --- Protected routes (require an authenticated session) ---
router.get('/2fa/setup', requireAuth, authController.setupTwoFactor);
router.post('/2fa/enable', requireAuth, authController.enableTwoFactor);
router.post('/2fa/disable', requireAuth, authController.disableTwoFactor);

module.exports = router;
