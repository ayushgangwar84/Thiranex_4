/**
 * middleware/auth.js
 * -------------------
 * Middleware functions that protect routes based on session state.
 */

/**
 * Require that the request has a valid authenticated session.
 * If 2FA is enabled for the account, also require that the 2FA
 * step has been completed for this session (req.session.twoFactorPending
 * must NOT be true).
 *
 * Used on API routes - responds with JSON 401 rather than a redirect,
 * since the frontend JS decides how to handle "not authenticated".
 */
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Please log in to continue.' });
  }
  if (req.session.twoFactorPending) {
    return res.status(401).json({ error: 'Two-factor verification required.' });
  }
  return next();
}

/**
 * Require that a login has happened and password has been verified,
 * but the account still needs to complete the 2FA step. Used only by
 * the /api/auth/verify-2fa route itself.
 */
function requireTwoFactorPending(req, res, next) {
  if (!req.session || !req.session.pendingUserId) {
    return res.status(401).json({ error: 'No pending two-factor verification for this session.' });
  }
  return next();
}

module.exports = { requireAuth, requireTwoFactorPending };
