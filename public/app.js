document.addEventListener('DOMContentLoaded', () => {
    // Tab Switching Logic
    const navLinks = document.querySelectorAll('nav a');
    const tabContents = document.querySelectorAll('.tab-content');

    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const targetTab = link.getAttribute('data-tab');

            navLinks.forEach(l => l.classList.remove('active'));
            tabContents.forEach(t => t.classList.remove('active'));

            link.classList.add('active');
            document.getElementById(targetTab).classList.add('active');
        });
    });

    // Search & API Integration Logic
    const searchBtn = document.getElementById('searchBtn');
    const mobileBtn = document.getElementById('mobileBtn');
    const passwordBtn = document.getElementById('passwordBtn');
    const searchInput = document.getElementById('searchInput');
    const mobileInput = document.getElementById('mobileInput');
    const passwordInput = document.getElementById('passwordInput');
    const resultsContainer = document.getElementById('resultsContainer');
    const actionPlanText = document.getElementById('actionPlanText');
    const mobileResult = document.getElementById('mobileResult');
    const passwordResult = document.getElementById('passwordResult');
    const accountResult = document.getElementById('accountResult');

    const showValidation = (element, message) => {
        element.className = 'section-result badge-danger';
        element.textContent = message;
    };

    const clearValidation = (element) => {
        element.className = 'section-result';
        element.textContent = '';
    };

    const validateMobile = () => {
        const mobile = mobileInput.value.trim();
        if (!mobile) {
            mobileBtn.disabled = true;
            showValidation(mobileResult, 'Mobile number is required.');
            return false;
        }
        if (!/^\+?[0-9 ()-]{7,20}$/.test(mobile)) {
            mobileBtn.disabled = true;
            showValidation(mobileResult, 'The mobile number data type does not match. Enter numbers only, with an optional + prefix.');
            return false;
        }
        mobileBtn.disabled = false;
        clearValidation(mobileResult);
        return true;
    };

    const validateAccount = () => {
        const query = searchInput.value.trim();
        if (!query) {
            searchBtn.disabled = true;
            showValidation(accountResult, 'Email address or username is required.');
            return false;
        }

        const isEmail = query.includes('@');
        const validEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(query);
        const validUsername = /^[A-Za-z0-9._-]{3,30}$/.test(query);

        if ((isEmail && !validEmail) || (!isEmail && !validUsername)) {
            searchBtn.disabled = true;
            showValidation(accountResult, 'The email or username data type does not match.');
            return false;
        }

        searchBtn.disabled = false;
        clearValidation(accountResult);
        return true;
    };

    const validatePassword = () => {
        const password = passwordInput.value;
        if (!password) {
            passwordBtn.disabled = true;
            showValidation(passwordResult, 'Password is required.');
            return false;
        }
        if (password.length < 8) {
            passwordBtn.disabled = true;
            showValidation(passwordResult, 'The password data type does not match. Use at least 8 characters.');
            return false;
        }

        passwordBtn.disabled = false;
        clearValidation(passwordResult);
        return true;
    };

    mobileInput.addEventListener('input', validateMobile);
    searchInput.addEventListener('input', validateAccount);
    passwordInput.addEventListener('input', validatePassword);

    validateMobile();
    validateAccount();
    validatePassword();

    searchBtn.addEventListener('click', async () => {
        if (!validateAccount()) return;
        const query = searchInput.value.trim();
        if (!query) {
            showValidation(accountResult, 'Email address or username is required.');
            return;
        }

        resultsContainer.innerHTML = `<p style="color: var(--text-muted);">Scanning global threat databases...</p>`;

        try {
            const response = await fetch('/api/check', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || 'Scan failed.');
            }

            // Render Results
            if (data.breachCount === 0) {
                resultsContainer.innerHTML = `
          <div class="card">
            <h3>Scan Result for: <code>${data.query}</code></h3>
            <p class="badge-safe">No public data breaches found! Your account looks secure.</p>
          </div>
        `;
                actionPlanText.innerText = "No immediate remediation needed. Maintain strong, unique passwords and enable 2FA across your main accounts.";
            } else {
                let breachListHtml = data.breaches.map(b => `<li><strong>${b}</strong></li>`).join('');
                resultsContainer.innerHTML = `
          <div class="card">
            <h3>Scan Result for: <code>${data.query}</code></h3>
            <p class="badge-danger">Found in ${data.breachCount} data breach(es):</p>
            <ul style="margin-top: 0.75rem; padding-left: 1.25rem; color: var(--text-muted);">
              ${breachListHtml}
            </ul>
          </div>
        `;
                actionPlanText.innerText = data.actionPlan;
            }

        } catch (err) {
            resultsContainer.innerHTML = `<p style="color: var(--danger);">Error: ${err.message}</p>`;
        }
    });

    mobileBtn.addEventListener('click', () => {
        if (!validateMobile()) return;
        const mobile = mobileInput.value.trim();
        mobileResult.className = 'section-result badge-safe';
        mobileResult.textContent = `Mobile number ${mobile} is ready for a separate leak lookup.`;
    });

    passwordBtn.addEventListener('click', async () => {
        if (!validatePassword()) return;
        const password = passwordInput.value;
        passwordResult.className = 'section-result';
        passwordResult.textContent = 'Checking password securely...';

        try {
            const response = await fetch('/api/password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password })
            });
            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.error || 'Password check failed.');
            }

            if (data.isPwned) {
                passwordResult.className = 'section-result badge-danger';
                passwordResult.textContent = `Password found in breach data ${data.count} time(s). Change it immediately.`;
            } else {
                passwordResult.className = 'section-result badge-safe';
                passwordResult.textContent = 'Password was not found in the checked breach database.';
            }
        } catch (error) {
            passwordResult.className = 'section-result badge-danger';
            passwordResult.textContent = `Error: ${error.message}`;
        }
    });
});