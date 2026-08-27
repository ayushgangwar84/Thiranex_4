-- ============================================================
-- Secure Login System - Database Schema
-- ============================================================
-- Run this file to create the database and users table:
--   mysql -u root -p < database/schema.sql
-- ============================================================

CREATE DATABASE IF NOT EXISTS secure_login_system
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE secure_login_system;

-- ------------------------------------------------------------
-- users table
-- ------------------------------------------------------------
-- Notes:
--   * We NEVER store plain-text passwords - only password_hash
--     (bcrypt/argon2 hash).
--   * We NEVER store raw TOTP/OTP codes - only the base32 secret
--     used to generate/verify them, and only when 2FA is enabled.
--   * email and username are UNIQUE + indexed for fast lookup
--     during login and duplicate-account checks.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                  INT AUTO_INCREMENT PRIMARY KEY,
    full_name           VARCHAR(100)  NOT NULL,
    username            VARCHAR(30)   NOT NULL,
    email               VARCHAR(255)  NOT NULL,
    password_hash       VARCHAR(255)  NOT NULL,
    two_factor_enabled  BOOLEAN       NOT NULL DEFAULT FALSE,
    two_factor_secret   VARCHAR(255)  DEFAULT NULL,
    failed_login_count  INT           NOT NULL DEFAULT 0,
    locked_until         DATETIME      DEFAULT NULL,
    created_at          DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP
                                       ON UPDATE CURRENT_TIMESTAMP,

    CONSTRAINT uq_users_username UNIQUE (username),
    CONSTRAINT uq_users_email    UNIQUE (email)
) ENGINE=InnoDB;

-- Explicit indexes (in addition to the UNIQUE constraints above,
-- which already create indexes) - kept here for clarity/documentation.
CREATE INDEX idx_users_email    ON users (email);
CREATE INDEX idx_users_username ON users (username);

-- ------------------------------------------------------------
-- sessions table
-- ------------------------------------------------------------
-- Used by express-mysql-session to persist server-side sessions
-- in the database instead of memory (so sessions survive server
-- restarts and work correctly in multi-instance deployments).
-- This table is created automatically by express-mysql-session
-- on first run, but is defined here explicitly for completeness.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    session_id  VARCHAR(128) COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    expires     INT UNSIGNED NOT NULL,
    data        MEDIUMTEXT COLLATE utf8mb4_bin
) ENGINE=InnoDB;
