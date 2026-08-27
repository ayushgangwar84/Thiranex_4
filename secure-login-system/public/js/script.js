/**
 * script.js
 * ---------
 * Client-side behavior for the login, registration, and dashboard pages.
 *
 * IMPORTANT: All validation performed here is for USER EXPERIENCE ONLY.
 * It can be bypassed (disabled JS, direct API calls, browser devtools),
 * so the server independently re-validates everything (see
 * server/validators.js). Never trust this file as a security boundary.
 */

(function () {
  'use strict';

  /** Small fetch wrapper: JSON in, JSON out, cookies included. */
  async function apiRequest(url, method, body) {
    const response = await fetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: body ? JSON.stringify(body) : undefined,
    });

    let data = {};
    try {
      data = await response.json();
    } catch (e) {
      // Non-JSON response body - leave data as {}
    }

    return { ok: response.ok, status: response.status, data };
  }

  function showAlert(el, message) {
    if (!el) return;
    el.textContent = message;
    el.classList.add('is-visible');
  }

  function hideAlert(el) {
    if (!el) return;
    el.textContent = '';
    el.classList.remove('is-visible');
  }

  function showFieldError(el, message) {
    if (!el) return;
    el.textContent = message;
    el.classList.add('is-visible');
  }

  function clearFieldErrors(form) {
    form.querySelectorAll('.field-error').forEach((el) => {
      el.textContent = '';
      el.classList.remove('is-visible');
    });
    form.querySelectorAll('input').forEach((el) => el.classList.remove('field--invalid'));
  }

  /* ======================================================================
     LOGIN PAGE
     ====================================================================== */

  const loginForm = document.getElementById('loginForm');
  if (loginForm) {
    const twoFactorForm = document.getElementById('twoFactorForm');
    const alertError = document.getElementById('loginAlertError');
    const alertSuccess = document.getElementById('loginAlertSuccess');
    const statusLed = document.getElementById('statusLed');
    const statusLabel = document.getElementById('statusLabel');
    const panelTitle = document.getElementById('panelTitle');
    const panelSubtitle = document.getElementById('panelSubtitle');
    const loginSubmitBtn = document.getElementById('loginSubmitBtn');

    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideAlert(alertError);
      hideAlert(alertSuccess);
      clearFieldErrors(loginForm);

      const identifier = document.getElementById('identifier').value.trim();
      const password = document.getElementById('password').value;

      if (!identifier || !password) {
        showAlert(alertError, 'Please enter both your email/username and password.');
        return;
      }

      loginSubmitBtn.disabled = true;
      loginSubmitBtn.textContent = 'Verifying...';

      const { ok, status, data } = await apiRequest('/api/auth/login', 'POST', { identifier, password });

      loginSubmitBtn.disabled = false;
      loginSubmitBtn.textContent = 'Login';

      if (!ok) {
        showAlert(alertError, data.error || 'Invalid email or password.');
        return;
      }

      if (data.twoFactorRequired) {
        loginForm.style.display = 'none';
        twoFactorForm.style.display = 'block';
        panelTitle.textContent = 'Verification Required';
        panelSubtitle.textContent = 'Enter the code from your authenticator app';
        statusLabel.textContent = 'Awaiting 2FA code';
        document.getElementById('totpCode').focus();
        return;
      }

      // Fully authenticated
      statusLed.classList.add('status-led--good');
      statusLabel.textContent = 'Access granted';
      showAlert(alertSuccess, `Login successful. Welcome, ${data.username}!`);
      setTimeout(() => {
        window.location.href = 'dashboard.html';
      }, 600);
    });
  }

  const twoFactorForm = document.getElementById('twoFactorForm');
  if (twoFactorForm) {
    const alertError = document.getElementById('loginAlertError');
    const alertSuccess = document.getElementById('loginAlertSuccess');
    const statusLed = document.getElementById('statusLed');
    const statusLabel = document.getElementById('statusLabel');
    const totpSubmitBtn = document.getElementById('twoFactorSubmitBtn');

    twoFactorForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideAlert(alertError);
      hideAlert(alertSuccess);

      const code = document.getElementById('totpCode').value.trim();
      const totpError = document.getElementById('totpError');
      totpError.textContent = '';
      totpError.classList.remove('is-visible');

      if (!/^\d{6}$/.test(code)) {
        showFieldError(totpError, 'Enter the 6-digit code from your app.');
        return;
      }

      totpSubmitBtn.disabled = true;
      totpSubmitBtn.textContent = 'Verifying...';

      const { ok, data } = await apiRequest('/api/auth/verify-2fa', 'POST', { code });

      totpSubmitBtn.disabled = false;
      totpSubmitBtn.textContent = 'Verify & Continue';

      if (!ok) {
        showAlert(alertError, data.error || 'Invalid verification code.');
        return;
      }

      statusLed.classList.add('status-led--good');
      statusLabel.textContent = 'Access granted';
      showAlert(alertSuccess, `Login successful. Welcome, ${data.username}!`);
      setTimeout(() => {
        window.location.href = 'dashboard.html';
      }, 600);
    });
  }

  /* ======================================================================
     REGISTRATION PAGE
     ====================================================================== */

  const registerForm = document.getElementById('registerForm');
  if (registerForm) {
    const alertError = document.getElementById('registerAlertError');
    const alertSuccess = document.getElementById('registerAlertSuccess');
    const passwordInput = document.getElementById('password');
    const confirmPasswordInput = document.getElementById('confirmPassword');
    const registerSubmitBtn = document.getElementById('registerSubmitBtn');
    const strengthLabel = document.getElementById('strengthLabel');
    const segments = registerForm.querySelectorAll('.strength-meter__segment');

    const requirementChecks = {
      length: (pw) => pw.length >= 8,
      upper: (pw) => /[A-Z]/.test(pw),
      lower: (pw) => /[a-z]/.test(pw),
      number: (pw) => /[0-9]/.test(pw),
      special: (pw) => /[^A-Za-z0-9]/.test(pw),
    };

    function updateStrengthMeter() {
      const pw = passwordInput.value;
      let metCount = 0;

      Object.entries(requirementChecks).forEach(([key, fn]) => {
        const met = fn(pw);
        const li = document.getElementById(`req-${key}`);
        if (li) li.classList.toggle('is-met', met);
        if (met) metCount += 1;
      });

      segments.forEach((seg, idx) => {
        seg.className = 'strength-meter__segment';
        if (idx < metCount) {
          if (metCount <= 2) seg.classList.add('is-filled-weak');
          else if (metCount <= 4) seg.classList.add('is-filled-fair');
          else seg.classList.add('is-filled-strong');
        }
      });

      if (pw.length === 0) {
        strengthLabel.textContent = 'Password Strength: —';
      } else if (metCount <= 2) {
        strengthLabel.textContent = 'Password Strength: Weak';
      } else if (metCount <= 4) {
        strengthLabel.textContent = 'Password Strength: Fair';
      } else {
        strengthLabel.textContent = 'Password Strength: Strong';
      }
    }

    passwordInput.addEventListener('input', updateStrengthMeter);

    registerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideAlert(alertError);
      hideAlert(alertSuccess);
      clearFieldErrors(registerForm);

      const fullName = document.getElementById('fullName').value.trim();
      const username = document.getElementById('username').value.trim();
      const email = document.getElementById('email').value.trim();
      const password = passwordInput.value;
      const confirmPassword = confirmPasswordInput.value;

      // Basic client-side checks (mirrors server rules; server is authoritative)
      let hasError = false;

      if (!fullName) {
        showFieldError(document.getElementById('fullNameError'), 'Full name is required.');
        hasError = true;
      }
      if (!/^[a-zA-Z0-9_-]{3,30}$/.test(username)) {
        showFieldError(document.getElementById('usernameError'), 'Username must be 3–30 characters (letters, numbers, _ or -).');
        hasError = true;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        showFieldError(document.getElementById('emailError'), 'Enter a valid email address.');
        hasError = true;
      }
      const allReqsMet = Object.values(requirementChecks).every((fn) => fn(password));
      if (!allReqsMet) {
        showFieldError(document.getElementById('passwordError'), 'Password does not meet all requirements above.');
        hasError = true;
      }
      if (password !== confirmPassword) {
        showFieldError(document.getElementById('confirmPasswordError'), 'Passwords do not match.');
        hasError = true;
      }

      if (hasError) return;

      registerSubmitBtn.disabled = true;
      registerSubmitBtn.textContent = 'Creating account...';

      const { ok, data } = await apiRequest('/api/auth/register', 'POST', {
        fullName, username, email, password, confirmPassword,
      });

      registerSubmitBtn.disabled = false;
      registerSubmitBtn.textContent = 'Register';

      if (!ok) {
        showAlert(alertError, data.error || 'Registration failed. Please try again.');
        return;
      }

      showAlert(alertSuccess, data.message || 'Account created successfully. You can now log in.');
      registerForm.reset();
      updateStrengthMeter();
      setTimeout(() => {
        window.location.href = 'index.html';
      }, 1200);
    });
  }

  /* ======================================================================
     DASHBOARD PAGE
     ====================================================================== */

  const dashboardShell = document.getElementById('dashboardShell');
  if (dashboardShell) {
    const alertError = document.getElementById('dashboardAlertError');
    const alertSuccess = document.getElementById('dashboardAlertSuccess');

    async function loadDashboard() {
      const sessionRes = await apiRequest('/api/auth/session', 'GET');

      if (!sessionRes.ok || !sessionRes.data.authenticated) {
        window.location.href = 'index.html';
        return;
      }

      const profileRes = await apiRequest('/api/user/me', 'GET');
      if (!profileRes.ok) {
        window.location.href = 'index.html';
        return;
      }

      const profile = profileRes.data;
      document.getElementById('welcomeUsername').textContent = profile.username;
      document.getElementById('profileFullName').textContent = profile.fullName;
      document.getElementById('profileUsername').textContent = profile.username;
      document.getElementById('profileEmail').textContent = profile.email;
      document.getElementById('profileMemberSince').textContent = new Date(profile.memberSince).toLocaleDateString(undefined, {
        year: 'numeric', month: 'long', day: 'numeric',
      });

      updateTwoFactorUI(profile.twoFactorEnabled);
      dashboardShell.style.display = 'block';
    }

    function updateTwoFactorUI(enabled) {
      const pill = document.getElementById('twofaPill');
      const enableBtn = document.getElementById('enable2faBtn');
      const disableBtn = document.getElementById('disable2faBtn');

      if (enabled) {
        pill.textContent = '2FA Enabled';
        pill.classList.remove('pill-off');
        pill.classList.add('pill-on');
        enableBtn.style.display = 'none';
        disableBtn.style.display = 'inline-flex';
      } else {
        pill.textContent = '2FA Disabled';
        pill.classList.remove('pill-on');
        pill.classList.add('pill-off');
        enableBtn.style.display = 'inline-flex';
        disableBtn.style.display = 'none';
      }
    }

    // --- Logout ---
    document.getElementById('logoutBtn').addEventListener('click', async () => {
      await apiRequest('/api/auth/logout', 'POST');
      window.location.href = 'index.html';
    });

    // --- Enable 2FA flow ---
    const setupPanel = document.getElementById('twofaSetupPanel');
    const disablePanel = document.getElementById('twofaDisablePanel');

    document.getElementById('enable2faBtn').addEventListener('click', async () => {
      hideAlert(alertError);
      hideAlert(alertSuccess);
      const { ok, data } = await apiRequest('/api/auth/2fa/setup', 'GET');
      if (!ok) {
        showAlert(alertError, data.error || 'Could not start 2FA setup.');
        return;
      }
      document.getElementById('qrCodeImage').src = data.qrCode;
      document.getElementById('manualEntryKey').textContent = `Manual entry key: ${data.manualEntryKey}`;
      setupPanel.style.display = 'block';
    });

    document.getElementById('cancelEnable2faBtn').addEventListener('click', () => {
      setupPanel.style.display = 'none';
      document.getElementById('enableTotpCode').value = '';
    });

    document.getElementById('confirmEnable2faBtn').addEventListener('click', async () => {
      const code = document.getElementById('enableTotpCode').value.trim();
      const errorEl = document.getElementById('enableTotpError');
      errorEl.textContent = '';
      errorEl.classList.remove('is-visible');

      if (!/^\d{6}$/.test(code)) {
        showFieldError(errorEl, 'Enter the 6-digit code from your app.');
        return;
      }

      const { ok, data } = await apiRequest('/api/auth/2fa/enable', 'POST', { code });
      if (!ok) {
        showFieldError(errorEl, data.error || 'Invalid code. Please try again.');
        return;
      }

      setupPanel.style.display = 'none';
      document.getElementById('enableTotpCode').value = '';
      showAlert(alertSuccess, data.message || 'Two-factor authentication enabled.');
      updateTwoFactorUI(true);
    });

    // --- Disable 2FA flow ---
    document.getElementById('disable2faBtn').addEventListener('click', () => {
      hideAlert(alertError);
      hideAlert(alertSuccess);
      disablePanel.style.display = 'block';
    });

    document.getElementById('cancelDisable2faBtn').addEventListener('click', () => {
      disablePanel.style.display = 'none';
      document.getElementById('disableTotpCode').value = '';
    });

    document.getElementById('confirmDisable2faBtn').addEventListener('click', async () => {
      const code = document.getElementById('disableTotpCode').value.trim();
      const errorEl = document.getElementById('disableTotpError');
      errorEl.textContent = '';
      errorEl.classList.remove('is-visible');

      if (!/^\d{6}$/.test(code)) {
        showFieldError(errorEl, 'Enter the 6-digit code from your app.');
        return;
      }

      const { ok, data } = await apiRequest('/api/auth/2fa/disable', 'POST', { code });
      if (!ok) {
        showFieldError(errorEl, data.error || 'Invalid code. Please try again.');
        return;
      }

      disablePanel.style.display = 'none';
      document.getElementById('disableTotpCode').value = '';
      showAlert(alertSuccess, data.message || 'Two-factor authentication disabled.');
      updateTwoFactorUI(false);
    });

    loadDashboard();
  }
})();
