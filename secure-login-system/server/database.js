/**
 * database.js
 * -----------
 * Creates and exports a MySQL connection pool using mysql2/promise.
 *
 * A connection pool (rather than a single connection) is used so the
 * server can handle multiple concurrent requests efficiently and
 * automatically reconnect if a connection drops.
 *
 * All queries executed elsewhere in this app MUST use parameterized
 * queries (the `?` placeholder syntax) via this pool to prevent SQL
 * injection. Never build SQL strings by concatenating user input.
 */

const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host: process.env.DATABASE_HOST,
  port: process.env.DATABASE_PORT || 3306,
  user: process.env.DATABASE_USER,
  password: process.env.DATABASE_PASSWORD,
  database: process.env.DATABASE_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  // Ensure DATETIME columns come back as JS Date objects
  dateStrings: false,
});

/**
 * Simple helper to verify the database connection on startup.
 * Fails loudly (and early) rather than letting the app silently
 * accept requests it can't actually fulfil.
 */
async function verifyConnection() {
  const connection = await pool.getConnection();
  try {
    await connection.query('SELECT 1');
    console.log('Database connection verified.');
  } finally {
    connection.release();
  }
}

module.exports = { pool, verifyConnection };
