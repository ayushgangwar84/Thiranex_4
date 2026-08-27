/**
 * routes/user.js
 * --------------
 * Routes for authenticated user/account data (separate from the
 * auth flow itself). Currently used to back the dashboard page.
 */

const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { pool } = require('../database');

const router = express.Router();

/**
 * GET /api/user/me
 * Returns the current authenticated user's profile info.
 * Protected by requireAuth - unauthenticated requests get a 401.
 */
router.get('/me', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT full_name, username, email, two_factor_enabled, created_at
       FROM users WHERE id = ? LIMIT 1`,
      [req.session.userId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Account not found.' });
    }

    const user = rows[0];
    return res.status(200).json({
      fullName: user.full_name,
      username: user.username,
      email: user.email,
      twoFactorEnabled: !!user.two_factor_enabled,
      memberSince: user.created_at,
    });
  } catch (err) {
    console.error('Get profile error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
});

module.exports = router;
