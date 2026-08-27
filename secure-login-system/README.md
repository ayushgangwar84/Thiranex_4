# Secure Login System

A complete, modern **Login & Registration Web Application** built to demonstrate
authentication and account-security best practices, using Node.js, Express,
and MySQL.

> ⚠️ **Disclaimer:** This is an educational / cybersecurity mini-project. It
> demonstrates strong authentication fundamentals, but no application is
> "fully secure" — always get a professional security review before using
> any auth system in production, and keep dependencies patched.

---

## Project Overview

This project implements a self-contained authentication system covering the
full account lifecycle: registration, login, session-based access control,
logout, and optional two-factor authentication (2FA). It's designed as a
reference implementation of common defensive techniques rather than a
framework — the code is small enough to read end-to-end.

---

## Features

- **Registration** with full server-side validation (name, username, email,
  password complexity, duplicate detection)
- **Password hashing** with bcrypt (12 salt rounds) — plain-text passwords
  are never stored, logged, or transmitted onward
- **Login** using parameterized SQL queries, with a generic error message
  that never reveals whether an account exists
- **Session management** via `express-session`, backed by MySQL so sessions
  survive server restarts, with `HttpOnly` / `SameSite` cookies and session
  ID regeneration after authentication (session-fixation protection)
- **Secure logout** that destroys the server-side session and clears the
  cookie
- **Protected dashboard** — both server-side redirect and client-side
  session check block unauthenticated access
- **Rate limiting** on login/registration endpoints (IP-based) plus a
  temporary, self-clearing account-level cool-down after repeated failed
  login attempts (not a permanent lockout)
- **Security headers** via Helmet (CSP, X-Frame-Options, X-Content-Type-Options, HSTS)
- **Optional TOTP-based 2FA** with QR-code enrollment (Google
  Authenticator / Microsoft Authenticator compatible)
- Clean, responsive, accessible "access-control panel" themed UI

---

## Technology Stack

| Layer     | Technology |
|-----------|------------|
| Frontend  | HTML5, CSS3, vanilla JavaScript |
| Backend   | Node.js, Express.js |
| Database  | MySQL (or MariaDB) |
| Password hashing | bcrypt |
| Sessions  | express-session + express-mysql-session |
| Security headers | helmet |
| Rate limiting | express-rate-limit |
| 2FA | speakeasy (TOTP) + qrcode |
| Input validation | validator + custom rules |

---

## Installation

### Prerequisites
- Node.js 18+ and npm
- A running MySQL or MariaDB server

### 1. Install dependencies

```bash
npm install
```

### 2. Set up the database

Create the database and tables using the provided schema:

```bash
mysql -u root -p < database/schema.sql
```

This creates a `secure_login_system` database with `users` and `sessions`
tables. It's recommended to create a dedicated, least-privilege DB user
rather than using `root`:

```sql
CREATE USER 'login_app'@'localhost' IDENTIFIED BY 'a-strong-password-here';
GRANT ALL PRIVILEGES ON secure_login_system.* TO 'login_app'@'localhost';
FLUSH PRIVILEGES;
```

### 3. Configure environment variables

Copy the example file and fill in real values:

```bash
cp .env.example .env
```

Edit `.env`:

```text
PORT=3000
NODE_ENV=development

DATABASE_HOST=localhost
DATABASE_PORT=3306
DATABASE_USER=login_app
DATABASE_PASSWORD=a-strong-password-here
DATABASE_NAME=secure_login_system

SESSION_SECRET=<generate with the command below>
SESSION_MAX_AGE_MS=1800000

LOGIN_RATE_LIMIT_MAX=10
LOGIN_RATE_LIMIT_WINDOW_MIN=15

TWO_FACTOR_ISSUER=SecureLoginSystem
```

Generate a strong `SESSION_SECRET`:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

**Never commit your real `.env` file.** It's already listed in `.gitignore`.

---

## How to Run the Application

```bash
npm start
```

The app will:
1. Verify it can connect to the database (fails fast with a clear error if not)
2. Start listening at `http://localhost:3000`

Open `http://localhost:3000` in your browser — you'll land on the login
page. Use **Create Account** to register your first user.

For development with auto-restart on file changes:

```bash
npm run dev
```

---

## Authentication Flow

**Registration**
```text
User submits form → server validates input → checks for duplicate
email/username → hashes password with bcrypt → stores user record
```

**Login (no 2FA)**
```text
User submits credentials → server looks up account (parameterized query)
→ compares password against stored hash → regenerates session ID →
creates authenticated session → redirects to dashboard
```

**Login (2FA enabled)**
```text
Password verified → session marked "pending 2FA" (not yet authenticated)
→ user enters 6-digit code from authenticator app → server verifies TOTP
→ regenerates session ID again → creates fully authenticated session →
redirects to dashboard
```

**Logout**
```text
Server destroys the session record → clears the session cookie →
redirects to login page
```

---

## Security Features

| Risk | Mitigation |
|------|------------|
| Password theft | bcrypt hashing (12 rounds), passwords never logged or stored in plain text |
| SQL injection | All queries use parameterized placeholders (`?`) via `mysql2` — string concatenation is never used to build SQL |
| Brute-force login | IP-based rate limiting (`express-rate-limit`) + temporary per-account cool-down after 5 failed attempts (auto-clears after 1 minute — not a permanent lockout) |
| Session fixation | Session ID is regenerated after password verification and again after 2FA verification |
| Session/cookie theft | Cookies are `HttpOnly` (inaccessible to JS) and `SameSite=Lax`; `Secure` flag is enabled automatically when `NODE_ENV=production` (requires HTTPS) |
| Clickjacking, MIME sniffing, etc. | `helmet` sets `X-Frame-Options`, `X-Content-Type-Options`, a restrictive `Content-Security-Policy`, and HSTS |
| Account enumeration | Login and registration failures return generic messages that don't reveal which field or account was invalid |
| Weak passwords | Enforced minimum length + uppercase/lowercase/number/special-character requirements, checked both client- and server-side |
| Unauthorized dashboard access | Server-side redirect guard on `/dashboard.html` + client-side session check before rendering account data |
| Stolen password + no second factor | Optional TOTP 2FA; OTP codes are verified in real time and never stored |

**Note on rate limiting:** per the project brief, failed attempts trigger a
short, self-clearing cool-down rather than a permanent account lock, so a
legitimate user who mistypes their password a few times is never
permanently locked out.

---

## 2FA Setup (for end users)

1. Log in and go to the dashboard.
2. Under **Two-Factor Authentication**, click **Enable 2FA**.
3. Scan the QR code with an authenticator app (Google Authenticator,
   Microsoft Authenticator, Authy, etc.), or enter the manual key shown
   below it.
4. Enter the 6-digit code the app generates and click **Confirm & Enable**.
5. From now on, logging in will require that code as a second step.

To disable 2FA, click **Disable 2FA** on the dashboard and confirm with a
current code from your app.

---

## Testing Instructions

The project was manually tested end-to-end. To exercise the same scenarios
yourself (e.g. with `curl` or Postman) against a running instance:

| Scenario | How to test |
|----------|--------------|
| Incorrect password | POST `/api/auth/login` with a wrong password → expect `401` and a generic error |
| Empty fields | Submit the login/register form with fields blank → expect `400` with a validation message |
| Invalid email | Register with a malformed email → expect `400` |
| Weak password | Register with e.g. `password123` → expect `400` listing the missing requirement |
| Duplicate account | Register twice with the same email/username → expect `409` |
| SQL injection | Try `identifier = "' OR '1'='1"` on login → expect a normal `401`, not an error or bypass |
| Repeated failed logins | Fail login 5 times → the 5th+ attempt returns `429` for about a minute, even with the correct password |
| Unauthorized dashboard access | Request `/dashboard.html` or `/api/user/me` without a session → expect a redirect / `401` |
| Session expiration | Wait past `SESSION_MAX_AGE_MS` of inactivity → session is no longer valid |
| Logout | POST `/api/auth/logout`, then request `/api/user/me` → expect `401` |
| Invalid 2FA code | Submit a wrong 6-digit code during 2FA login or setup → expect `401` and no session upgrade |

---

## Project Structure

```text
secure-login-system/
│
├── public/
│   ├── index.html            # Login page (+ inline 2FA code step)
│   ├── register.html         # Registration page
│   ├── dashboard.html        # Protected dashboard (profile + 2FA management)
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
│
├── server/
│   ├── server.js             # App entry point, security middleware, sessions
│   ├── database.js           # MySQL connection pool
│   ├── validators.js         # Server-side input validation
│   ├── middleware/
│   │   └── auth.js           # requireAuth / requireTwoFactorPending guards
│   ├── routes/
│   │   ├── auth.js           # /api/auth/* routes + rate limiters
│   │   └── user.js           # /api/user/* routes
│   └── controllers/
│       └── authController.js # Registration, login, 2FA, logout logic
│
├── database/
│   └── schema.sql            # users + sessions table definitions
│
├── .env.example
├── .gitignore
├── package.json
└── README.md
```

---

## Example Output

**Successful registration:**
```text
Account created successfully. You can now log in.
```

**Successful login:**
```text
Login successful.
Welcome, Ayush!
```

**Failed login:**
```text
Invalid email or password.
```

**Unauthorized dashboard access:**
```text
Please log in to continue.
```

**Successful logout:**
```text
You have been logged out successfully.
```

---

## Security Limitations

Being transparent about what this project does **not** cover:

- No "Forgot Password" / email-based password reset flow is implemented
  (the link is present in the UI but not wired up) — a real implementation
  needs time-limited, single-use reset tokens sent via a verified email
  channel.
- No email verification step during registration.
- No CSRF token is used beyond `SameSite=Lax` cookies; a dedicated
  CSRF-token middleware (e.g. `csurf`-style double-submit cookie) is
  recommended for a production deployment that supports cross-site forms.
- No account audit log (login history, IP tracking, device list).
- The temporary account lockout is per-account, not per-IP-and-account, so
  a distributed attacker targeting many accounts simultaneously is only
  slowed by the IP-based rate limiter, not the account cool-down.
- No HTTPS/TLS termination is configured here — deploy behind a reverse
  proxy (nginx, Caddy) or load balancer that terminates TLS, and set
  `NODE_ENV=production` so the `Secure` cookie flag activates.
- No automated test suite (unit/integration tests) is included.

---

## Future Improvements

- Email-based password reset with signed, expiring tokens
- Email verification on registration
- CSRF token middleware for defense-in-depth beyond `SameSite`
- Login/audit history visible to the user ("last login from...")
- WebAuthn / passkey support as an alternative to TOTP
- Account recovery codes for 2FA (in case the authenticator device is lost)
- Automated test suite (Jest/Supertest) covering the scenarios listed above
- Dockerfile + docker-compose for one-command local setup with MySQL
- Structured logging and monitoring/alerting on repeated auth failures

---

## License

MIT — provided for educational and defensive security purposes.
