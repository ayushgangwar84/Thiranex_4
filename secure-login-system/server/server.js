/**
 * server.js
 * ---------
 * Application entry point. Wires together security middleware,
 * session management, routes, and static file serving.
 *
 * Run with: npm start   (or: node server/server.js)
 */

require('dotenv').config();

const path = require('path');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);

const { pool, verifyConnection } = require('./database');
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/user');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const SESSION_COOKIE_NAME = 'sid';

// ------------------------------------------------------------------
// Security headers (Helmet)
// ------------------------------------------------------------------
// Helmet sets a range of HTTP headers to protect against common
// attacks: clickjacking (X-Frame-Options / frame-ancestors), MIME
// sniffing (X-Content-Type-Options), and more.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"], // allow our own <style>/CSS
        imgSrc: ["'self'", 'data:'], // 'data:' needed for the base64 QR code image
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'self'"], // clickjacking protection
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  })
);

// ------------------------------------------------------------------
// Body parsing
// ------------------------------------------------------------------
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// ------------------------------------------------------------------
// Session management
// ------------------------------------------------------------------
// Sessions are persisted in MySQL (via express-mysql-session) so they
// survive server restarts. The session ID cookie itself carries no
// user data - only an opaque ID referencing server-side session data.
const sessionStore = new MySQLStore({}, pool);

app.use(
  session({
    key: SESSION_COOKIE_NAME,
    secret: process.env.SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    rolling: true, // reset the expiry countdown on every request (inactivity timeout)
    cookie: {
      httpOnly: true, // not accessible to client-side JS - mitigates XSS cookie theft
      secure: IS_PRODUCTION, // only sent over HTTPS in production
      sameSite: 'lax', // CSRF mitigation while still allowing normal top-level navigation
      maxAge: parseInt(process.env.SESSION_MAX_AGE_MS, 10) || 30 * 60 * 1000,
    },
  })
);

// ------------------------------------------------------------------
// API routes
// ------------------------------------------------------------------
app.use('/api/auth', authRoutes);
app.use('/api/user', userRoutes);

// ------------------------------------------------------------------
// Page routes with server-side auth guarding
// ------------------------------------------------------------------
// The dashboard is only served if the request has an authenticated
// session; otherwise the user is redirected to the login page. This
// is a defense-in-depth measure - the dashboard page also performs a
// client-side session check via /api/auth/session before rendering
// any account data.
app.get('/dashboard.html', (req, res, next) => {
  if (!req.session || !req.session.userId) {
    return res.redirect('/index.html');
  }
  return next();
});

// ------------------------------------------------------------------
// Static frontend files
// ------------------------------------------------------------------
app.use(express.static(path.join(__dirname, '..', 'public')));

// Root -> login page
app.get('/', (req, res) => {
  res.redirect('/index.html');
});

// ------------------------------------------------------------------
// 404 handler
// ------------------------------------------------------------------
app.use((req, res) => {
  res.status(404).json({ error: 'Not found.' });
});

// ------------------------------------------------------------------
// Generic error handler (never leak stack traces to the client)
// ------------------------------------------------------------------
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Something went wrong. Please try again later.' });
});

// ------------------------------------------------------------------
// Start server
// ------------------------------------------------------------------
async function start() {
  try {
    await verifyConnection();
    app.listen(PORT, () => {
      console.log(`Secure Login System running at http://localhost:${PORT}`);
      console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
    });
  } catch (err) {
    console.error('Failed to start server:', err.message);
    process.exit(1);
  }
}

// Only auto-start when run directly (not when imported, e.g. for tests)
if (require.main === module) {
  start();
}

module.exports = app;
