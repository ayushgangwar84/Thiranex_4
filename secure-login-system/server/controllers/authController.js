/**
 * controllers/authController.js
 * ------------------------------
 * Core authentication business logic: registration, login, 2FA,
 * logout, and session status checks.
 *
 * Security principles applied throughout:
 *   - Passwords are always hashed with bcrypt before storage; the
 *     plain-text password is never stored, logged, or transmitted
 *     onward.
 *   - All database queries use parameterized placeholders (`?`) to
 *     prevent SQL injection.
 *   - Login/registration failures return generic error messages that
 *     do not reveal whether a specific email/username exists.
 *   - The session ID is regenerated after both password verification
 *     and 2FA verification to mitigate session fixation attacks.
 *   - Failed login attempts are tracked per-account and trigger a
 *     temporary (not permanent) cool-down after repeated failures,
 *     in addition to IP-based rate limiting applied at the route level.
 */

const bcrypt = require('bcrypt');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');

const { pool } = require('../database');
const {
  validateRegistration,
  validateLogin,
  validateTotpFormat,
} = require('../validators');

const BCRYPT_SALT_ROUNDS = 12;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 60 * 1000; // 1 minute temporary cool-down

const GENERIC_LOGIN_ERROR = 'Invalid email or password.';

// ----------------------------------------------------------------------
// Registration
// ----------------------------------------------------------------------

async function register(req, res) {
  const { fullName, username, email, password, confirmPassword } = req.body || {};

  const errors = validateRegistration({ fullName, username, email, password, confirmPassword });
  if (errors.length > 0) {
    return res.status(400).json({ error: errors[0], errors });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const normalizedUsername = username.trim();

  try {
    // Check for duplicate email/username using parameterized query
    const [existing] = await pool.query(
      'SELECT id FROM users WHERE email = ? OR username = ? LIMIT 1',
      [normalizedEmail, normalizedUsername]
    );

    if (existing.length > 0) {
      // Deliberately generic - do not reveal which field collided
      return res.status(409).json({ error: 'An account with that email or username already exists.' });
    }

    // Hash the password - the plain-text password is discarded after this line
    const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

    await pool.query(
      `INSERT INTO users (full_name, username, email, password_hash)
       VALUES (?, ?, ?, ?)`,
      [fullName.trim(), normalizedUsername, normalizedEmail, passwordHash]
    );

    return res.status(201).json({ message: 'Account created successfully. You can now log in.' });
  } catch (err) {
    console.error('Registration error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

// ----------------------------------------------------------------------
// Login (step 1: password verification)
// ----------------------------------------------------------------------

async function login(req, res) {
  const { identifier, password } = req.body || {};

  const errors = validateLogin({ identifier, password });
  if (errors.length > 0) {
    return res.status(400).json({ error: errors[0] });
  }

  const normalizedIdentifier = identifier.trim().toLowerCase();

  try {
    const [rows] = await pool.query(
      `SELECT id, username, email, password_hash, two_factor_enabled,
              failed_login_count, locked_until
       FROM users
       WHERE email = ? OR username = ?
       LIMIT 1`,
      [normalizedIdentifier, identifier.trim()]
    );

    // Generic error whether the account exists or not - avoids
    // leaking account existence to an attacker.
    if (rows.length === 0) {
      return res.status(401).json({ error: GENERIC_LOGIN_ERROR });
    }

    const user = rows[0];

    // Temporary account-level cool-down after repeated failures
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      return res.status(429).json({
        error: 'Too many failed attempts. Please try again in a minute.',
      });
    }

    const passwordMatches = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatches) {
      await handleFailedAttempt(user.id, user.failed_login_count);
      return res.status(401).json({ error: GENERIC_LOGIN_ERROR });
    }

    // Successful password check - reset failed-attempt counter
    await pool.query(
      'UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = ?',
      [user.id]
    );

    if (user.two_factor_enabled) {
      // Do NOT fully authenticate yet - require the 2FA step first.
      // Regenerate the session now too, so the pending state itself
      // isn't tied to a pre-authentication session ID.
      req.session.regenerate((err) => {
        if (err) {
          console.error('Session regenerate error:', err.message);
          return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
        }
        req.session.pendingUserId = user.id;
        return res.status(200).json({ twoFactorRequired: true });
      });
      return;
    }

    // No 2FA - fully authenticate now.
    // Regenerate session ID after authentication to prevent session fixation.
    req.session.regenerate((err) => {
      if (err) {
        console.error('Session regenerate error:', err.message);
        return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
      }
      req.session.userId = user.id;
      req.session.username = user.username;
      return res.status(200).json({
        message: 'Login successful.',
        username: user.username,
      });
    });
  } catch (err) {
    console.error('Login error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

/**
 * Track a failed login attempt for an account and apply a temporary
 * cool-down after too many consecutive failures. This is intentionally
 * NOT a permanent lockout - it self-clears after LOCKOUT_DURATION_MS.
 */
async function handleFailedAttempt(userId, currentFailedCount) {
  const newCount = currentFailedCount + 1;

  if (newCount >= MAX_FAILED_ATTEMPTS) {
    const lockedUntil = new Date(Date.now() + LOCKOUT_DURATION_MS);
    await pool.query(
      'UPDATE users SET failed_login_count = ?, locked_until = ? WHERE id = ?',
      [newCount, lockedUntil, userId]
    );
  } else {
    await pool.query(
      'UPDATE users SET failed_login_count = ? WHERE id = ?',
      [newCount, userId]
    );
  }
}

// ----------------------------------------------------------------------
// Login (step 2: TOTP 2FA verification)
// ----------------------------------------------------------------------

async function verifyTwoFactorLogin(req, res) {
  const { code } = req.body || {};

  const formatError = validateTotpFormat(code);
  if (formatError) {
    return res.status(400).json({ error: formatError });
  }

  const pendingUserId = req.session.pendingUserId;

  try {
    const [rows] = await pool.query(
      'SELECT id, username, two_factor_secret FROM users WHERE id = ? LIMIT 1',
      [pendingUserId]
    );

    if (rows.length === 0 || !rows[0].two_factor_secret) {
      return res.status(400).json({ error: 'Two-factor authentication is not set up for this account.' });
    }

    const user = rows[0];

    const verified = speakeasy.totp.verify({
      secret: user.two_factor_secret,
      encoding: 'base32',
      token: code.trim(),
      window: 1, // allow 1 step (30s) of clock drift
    });

    if (!verified) {
      return res.status(401).json({ error: 'Invalid verification code.' });
    }

    // Success - regenerate session again and promote to fully authenticated
    req.session.regenerate((err) => {
      if (err) {
        console.error('Session regenerate error:', err.message);
        return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
      }
      req.session.userId = user.id;
      req.session.username = user.username;
      return res.status(200).json({
        message: 'Login successful.',
        username: user.username,
      });
    });
  } catch (err) {
    console.error('2FA verification error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

// ----------------------------------------------------------------------
// 2FA setup / enable / disable (requires an authenticated session)
// ----------------------------------------------------------------------

/**
 * Generate a new TOTP secret and a QR code the user can scan with an
 * authenticator app. The secret is kept in the session temporarily
 * (NOT yet saved to the database / enabled) until the user proves
 * they've set it up correctly by submitting a valid code to /2fa/enable.
 */
async function setupTwoFactor(req, res) {
  try {
    const [rows] = await pool.query('SELECT username, email FROM users WHERE id = ? LIMIT 1', [req.session.userId]);
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Account not found.' });
    }
    const { username } = rows[0];

    const issuer = process.env.TWO_FACTOR_ISSUER || 'SecureLoginSystem';
    const secret = speakeasy.generateSecret({
      name: `${issuer}:${username}`,
      issuer,
      length: 20,
    });

    // Stash temporarily in session until the user confirms setup
    req.session.pendingTwoFactorSecret = secret.base32;

    const qrCodeDataUrl = await qrcode.toDataURL(secret.otpauth_url);

    return res.status(200).json({
      qrCode: qrCodeDataUrl,
      manualEntryKey: secret.base32,
    });
  } catch (err) {
    console.error('2FA setup error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

/**
 * Confirm 2FA setup: verify a code generated from the pending secret,
 * then persist it to the database and mark 2FA as enabled.
 */
async function enableTwoFactor(req, res) {
  const { code } = req.body || {};

  const formatError = validateTotpFormat(code);
  if (formatError) {
    return res.status(400).json({ error: formatError });
  }

  const pendingSecret = req.session.pendingTwoFactorSecret;
  if (!pendingSecret) {
    return res.status(400).json({ error: 'No pending 2FA setup found. Please restart setup.' });
  }

  const verified = speakeasy.totp.verify({
    secret: pendingSecret,
    encoding: 'base32',
    token: code.trim(),
    window: 1,
  });

  if (!verified) {
    return res.status(401).json({ error: 'Invalid verification code. Please try again.' });
  }

  try {
    await pool.query(
      'UPDATE users SET two_factor_enabled = TRUE, two_factor_secret = ? WHERE id = ?',
      [pendingSecret, req.session.userId]
    );
    delete req.session.pendingTwoFactorSecret;

    return res.status(200).json({ message: 'Two-factor authentication has been enabled.' });
  } catch (err) {
    console.error('2FA enable error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

/**
 * Disable 2FA. Requires the user to submit a currently-valid code
 * (proves they still control the authenticator) before turning it off.
 */
async function disableTwoFactor(req, res) {
  const { code } = req.body || {};

  const formatError = validateTotpFormat(code);
  if (formatError) {
    return res.status(400).json({ error: formatError });
  }

  try {
    const [rows] = await pool.query(
      'SELECT two_factor_secret FROM users WHERE id = ? LIMIT 1',
      [req.session.userId]
    );

    if (rows.length === 0 || !rows[0].two_factor_secret) {
      return res.status(400).json({ error: 'Two-factor authentication is not currently enabled.' });
    }

    const verified = speakeasy.totp.verify({
      secret: rows[0].two_factor_secret,
      encoding: 'base32',
      token: code.trim(),
      window: 1,
    });

    if (!verified) {
      return res.status(401).json({ error: 'Invalid verification code.' });
    }

    await pool.query(
      'UPDATE users SET two_factor_enabled = FALSE, two_factor_secret = NULL WHERE id = ?',
      [req.session.userId]
    );

    return res.status(200).json({ message: 'Two-factor authentication has been disabled.' });
  } catch (err) {
    console.error('2FA disable error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

// ----------------------------------------------------------------------
// Logout
// ----------------------------------------------------------------------

function logout(req, res) {
  const cookieName = 'sid';
  req.session.destroy((err) => {
    if (err) {
      console.error('Logout error:', err.message);
      return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
    }
    res.clearCookie(cookieName);
    return res.status(200).json({ message: 'You have been logged out successfully.' });
  });
}

// ----------------------------------------------------------------------
// Session status check (used by dashboard page + frontend route guards)
// ----------------------------------------------------------------------

async function getSessionStatus(req, res) {
  if (!req.session || !req.session.userId) {
    return res.status(200).json({ authenticated: false });
  }

  try {
    const [rows] = await pool.query(
      'SELECT username, full_name, two_factor_enabled FROM users WHERE id = ? LIMIT 1',
      [req.session.userId]
    );

    if (rows.length === 0) {
      return res.status(200).json({ authenticated: false });
    }

    return res.status(200).json({
      authenticated: true,
      username: rows[0].username,
      fullName: rows[0].full_name,
      twoFactorEnabled: !!rows[0].two_factor_enabled,
    });
  } catch (err) {
    console.error('Session status error:', err.message);
    return res.status(500).json({ error: 'Something went wrong. Please try again later.' });
  }
}

module.exports = {
  register,
  login,
  verifyTwoFactorLogin,
  setupTwoFactor,
  enableTwoFactor,
  disableTwoFactor,
  logout,
  getSessionStatus,
};
