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
    const searchInput = document.getElementById('searchInput');
    const mobileInput = document.getElementById('mobileInput');
    const resultsContainer = document.getElementById('resultsContainer');
    const mobileResult = document.getElementById('mobileResult');
    const accountResult = document.getElementById('accountResult');

    const showValidation = (element, message) => {
        element.className = 'section-result badge-danger';
        element.textContent = message;
    };

    const clearValidation = (element) => {
        element.className = 'section-result';
        element.textContent = '';
    };

    const validateMobile = (showError = false) => {
        const mobile = mobileInput.value.trim();
        if (!mobile) {
            if (showError) showValidation(mobileResult, 'Mobile number is required.');
            return false;
        }
        if (!/^\+?[0-9 ()-]{7,20}$/.test(mobile)) {
            if (showError) showValidation(mobileResult, 'The mobile number data type does not match. Enter numbers only.');
            return false;
        }
        clearValidation(mobileResult);
        return true;
    };

    const validateAccount = (showError = false) => {
        const query = searchInput.value.trim();
        if (!query) {
            if (showError) showValidation(accountResult, 'Email address or username is required.');
            return false;
        }

        const isEmail = query.includes('@');
        const validEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(query);
        const validUsername = /^[A-Za-z0-9._-]{3,30}$/.test(query);

        if ((isEmail && !validEmail) || (!isEmail && !validUsername)) {
            if (showError) showValidation(accountResult, 'The email or username data type does not match.');
            return false;
        }

        clearValidation(accountResult);
        return true;
    };

    mobileInput.addEventListener('input', () => validateMobile(false));
    searchInput.addEventListener('input', () => validateAccount(false));

    clearValidation(mobileResult);
    clearValidation(accountResult);

    searchBtn.addEventListener('click', async () => {
        if (!validateAccount(true)) return;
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
            ${renderSourceResults(data.sources)}
          </div>
        `;
            } else {
                let breachListHtml = data.breaches.map(b => `<li><strong>${b}</strong></li>`).join('');
                resultsContainer.innerHTML = `
          <div class="card">
            <h3>Scan Result for: <code>${data.query}</code></h3>
            <p class="badge-danger">Found in ${data.breachCount} unique breach(es):</p>
            <ul style="margin-top: 0.75rem; padding-left: 1.25rem; color: var(--text-muted);">
              ${breachListHtml}
            </ul>
            ${renderSourceResults(data.sources)}
          </div>
        `;
            }

        } catch (err) {
            resultsContainer.innerHTML = `<p style="color: var(--danger);">Error: ${err.message}</p>`;
        }
    });

    mobileBtn.addEventListener('click', () => {
        if (!validateMobile(true)) return;
        const mobile = mobileInput.value.trim();
        mobileResult.className = 'section-result badge-safe';
        mobileResult.textContent = `Mobile number ${mobile} is ready for a separate leak lookup.`;
    });

    const renderSourceResults = (sources = {}) => {
        const renderSource = (title, values) => {
            const uniqueValues = [...new Set((values || []).map(value => String(value)))];
            if (uniqueValues.length === 0) {
                return `<p><strong>${title}:</strong> No breaches returned.</p>`;
            }
            return `<p><strong>${title}:</strong> ${uniqueValues.join(', ')}</p>`;
        };

        return `
          <div style="margin-top: 1rem; border-top: 1px solid var(--border-color); padding-top: 1rem;">
            ${renderSource('LeakCheck', sources.leakCheck)}
            ${renderSource('XposedOrNot', sources.xposedOrNot)}
          </div>
        `;
    };
});