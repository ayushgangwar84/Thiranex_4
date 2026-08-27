/**
 * validators.js
 * -------------
 * Server-side input validation helpers.
 *
 * IMPORTANT: Client-side validation (in public/js/script.js) exists only
 * for user experience. It can always be bypassed (disabled JS, direct API
 * calls via curl/Postman, etc.), so the SERVER must always independently
 * validate everything again. This module is that final line of defense.
 */

const validator = require('validator');

const USERNAME_MIN_LENGTH = 3;
const USERNAME_MAX_LENGTH = 30;
const PASSWORD_MIN_LENGTH = 8;

// Only allow letters, numbers, underscores, and hyphens in usernames
const USERNAME_REGEX = /^[a-zA-Z0-9_-]+$/;

/**
 * Validate a full name field (basic non-empty / length / character check).
 */
function validateFullName(fullName) {
  if (typeof fullName !== 'string' || fullName.trim().length === 0) {
    return 'Full name is required.';
  }
  if (fullName.trim().length > 100) {
    return 'Full name must be 100 characters or fewer.';
  }
  return null;
}

/**
 * Validate an email address.
 */
function validateEmail(email) {
  if (typeof email !== 'string' || email.trim().length === 0) {
    return 'Email is required.';
  }
  if (!validator.isEmail(email)) {
    return 'Please enter a valid email address.';
  }
  if (email.length > 255) {
    return 'Email must be 255 characters or fewer.';
  }
  return null;
}

/**
 * Validate a username.
 */
function validateUsername(username) {
  if (typeof username !== 'string' || username.trim().length === 0) {
    return 'Username is required.';
  }
  const trimmed = username.trim();
  if (trimmed.length < USERNAME_MIN_LENGTH || trimmed.length > USERNAME_MAX_LENGTH) {
    return `Username must be between ${USERNAME_MIN_LENGTH} and ${USERNAME_MAX_LENGTH} characters.`;
  }
  if (!USERNAME_REGEX.test(trimmed)) {
    return 'Username may only contain letters, numbers, underscores, and hyphens.';
  }
  return null;
}

/**
 * Evaluate password strength/complexity.
 *
 * Requirements:
 *   - At least 8 characters
 *   - At least one uppercase letter
 *   - At least one lowercase letter
 *   - At least one number
 *   - At least one special character
 *
 * Returns an object: { valid: boolean, message: string|null, score: 0-4 }
 * The score can be used to drive a "Password Strength" UI indicator.
 */
function checkPasswordStrength(password) {
  if (typeof password !== 'string') {
    return { valid: false, message: 'Password is required.', score: 0 };
  }

  const checks = {
    length: password.length >= PASSWORD_MIN_LENGTH,
    uppercase: /[A-Z]/.test(password),
    lowercase: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[^A-Za-z0-9]/.test(password),
  };

  const score = Object.values(checks).filter(Boolean).length;

  if (!checks.length) {
    return { valid: false, message: `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`, score };
  }
  if (!checks.uppercase) {
    return { valid: false, message: 'Password must contain at least one uppercase letter.', score };
  }
  if (!checks.lowercase) {
    return { valid: false, message: 'Password must contain at least one lowercase letter.', score };
  }
  if (!checks.number) {
    return { valid: false, message: 'Password must contain at least one number.', score };
  }
  if (!checks.special) {
    return { valid: false, message: 'Password must contain at least one special character.', score };
  }

  return { valid: true, message: null, score };
}

/**
 * Validate the full registration payload.
 * Returns an array of error messages (empty array = valid).
 */
function validateRegistration({ fullName, username, email, password, confirmPassword }) {
  const errors = [];

  const fullNameError = validateFullName(fullName);
  if (fullNameError) errors.push(fullNameError);

  const usernameError = validateUsername(username);
  if (usernameError) errors.push(usernameError);

  const emailError = validateEmail(email);
  if (emailError) errors.push(emailError);

  const passwordCheck = checkPasswordStrength(password);
  if (!passwordCheck.valid) errors.push(passwordCheck.message);

  if (password !== confirmPassword) {
    errors.push('Passwords do not match.');
  }

  return errors;
}

/**
 * Validate login payload (basic presence checks only - the real
 * authentication check happens against the hashed password).
 */
function validateLogin({ identifier, password }) {
  const errors = [];
  if (typeof identifier !== 'string' || identifier.trim().length === 0) {
    errors.push('Email or username is required.');
  }
  if (typeof password !== 'string' || password.length === 0) {
    errors.push('Password is required.');
  }
  return errors;
}

/**
 * Validate a 6-digit TOTP code format (does not verify correctness,
 * just that it "looks like" a valid code before we bother checking it).
 */
function validateTotpFormat(code) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code.trim())) {
    return 'Verification code must be 6 digits.';
  }
  return null;
}

module.exports = {
  validateFullName,
  validateEmail,
  validateUsername,
  checkPasswordStrength,
  validateRegistration,
  validateLogin,
  validateTotpFormat,
};
