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
    const mobileResult = document.getElementById('mobileResult');
    const accountResult = document.getElementById('accountResult');
    const passwordResult = document.getElementById('passwordResult');
    const detailContexts = {};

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

    const validatePassword = (showError = false) => {
        const password = passwordInput.value;
        if (!password) {
            if (showError) showValidation(passwordResult, 'Password is required.');
            return false;
        }
        if (password.length < 8) {
            if (showError) showValidation(passwordResult, 'Password must be at least 8 characters.');
            return false;
        }

        clearValidation(passwordResult);
        return true;
    };

    mobileInput.addEventListener('input', () => validateMobile(false));
    searchInput.addEventListener('input', () => validateAccount(false));
    passwordInput.addEventListener('input', () => validatePassword(false));

    clearValidation(mobileResult);
    clearValidation(accountResult);
    clearValidation(passwordResult);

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

            console.log('[Raw Response] LeakCheck:', data.rawResponses?.leakCheck);
            console.log('[Raw Response] XposedOrNot:', data.rawResponses?.xposedOrNot);
            detailContexts.account = {
                query: data.query,
                sources: data.sources || {},
                breaches: data.breaches || []
            };

            // Render Results
            if (data.breachCount === 0) {
                resultsContainer.innerHTML = `
          <div class="card">
            <h3>Scan Result for: <code>${data.query}</code></h3>
            <p class="badge-safe">No public data breaches found! Your account looks secure.</p>
          </div>
        `;
            } else {
                const breachListHtml = renderBreachItems(data.breaches, 'account');
                resultsContainer.innerHTML = `
          <div class="card">
            <h3>Scan Result for: <code>${data.query}</code></h3>
            <p class="badge-danger">Found in ${data.breachCount} unique breach(es):</p>
            <ul style="margin-top: 0.75rem; padding-left: 1.25rem; color: var(--text-muted);">
              ${breachListHtml}
            </ul>
          </div>
        `;
            }

        } catch (err) {
            resultsContainer.innerHTML = `<p style="color: var(--danger);">Error: ${err.message}</p>`;
        }
    });

    mobileBtn.addEventListener('click', async () => {
        if (!validateMobile(true)) return;
        const mobile = mobileInput.value.trim();
        mobileResult.className = 'section-result';
        mobileResult.textContent = 'Checking LeakCheck...';

        try {
            const response = await fetch('/api/check-phone', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ phone: mobile })
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Phone check failed.');

            console.log('[Raw Response] LeakCheck phone:', data.rawResponse);
            detailContexts.phone = {
                query: data.query,
                sources: data.sources || { leakCheck: data.breaches || [], xposedOrNot: [] },
                breaches: data.breaches || []
            };

            if (data.breachCount === 0) {
                mobileResult.className = 'section-result badge-safe';
                mobileResult.textContent = 'No public data breaches found for this mobile number.';
            } else {
                mobileResult.className = 'section-result phone-breach-results';
                mobileResult.innerHTML = `<p class="badge-danger">Found in ${data.breachCount} unique breach(es):</p><ul>${renderBreachItems(data.breaches, 'phone')}</ul>`;
            }
        } catch (error) {
            mobileResult.className = 'section-result badge-danger';
            mobileResult.textContent = `Error: ${error.message}`;
        }
    });

    document.addEventListener('click', async (event) => {
        const button = event.target.closest('.breach-details-button');
        if (!button) return;

        const context = detailContexts[button.dataset.lookupContext];
        const index = Number(button.dataset.breachIndex);
        const breachName = context?.breaches[index];
        if (!context || !breachName) return;

        const listItem = button.closest('.breach-item');
        const currentPanel = listItem.querySelector('.breach-detail-panel');
        if (currentPanel) {
            currentPanel.remove();
            button.textContent = 'Details';
            return;
        }

        const source = getBreachSource(breachName, context.sources);
        button.disabled = true;
        button.textContent = 'Loading...';

        try {
            const response = await fetch('/api/breach-details', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query: context.query, breachName, source })
            });
            const details = await response.json();
            if (!response.ok) throw new Error(details.error || 'Could not load breach details.');

            console.log(`[Breach Details] ${details.source}:`, details);
            const panel = document.createElement('div');
            panel.className = 'breach-detail-panel';
            const detailGrid = document.createElement('dl');
            detailGrid.className = 'breach-detail-grid';
            const detailRows = source === 'leakcheck'
                ? [
                    ['Breach name', details.name],
                    ['Date', details.date],
                    ['Exposed fields', details.fields]
                ]
                : flattenDetailRows(details.analytics);

            detailRows.forEach(([label, value]) => {
                const row = document.createElement('div');
                row.className = 'breach-detail-row';
                const term = document.createElement('dt');
                term.textContent = label;
                const description = document.createElement('dd');
                description.textContent = formatDetailValue(value);
                row.append(term, description);
                detailGrid.append(row);
            });
            panel.append(detailGrid);
            listItem.append(panel);
            button.textContent = 'Hide Details';
        } catch (error) {
            console.error('[Breach Details] Lookup failed:', error);
            const panel = document.createElement('p');
            panel.className = 'breach-detail-panel badge-danger';
            panel.textContent = error.message;
            listItem.append(panel);
            button.textContent = 'Hide Details';
        } finally {
            button.disabled = false;
        }
    });

    passwordBtn.addEventListener('click', async () => {
        if (!validatePassword(true)) return;
        passwordResult.className = 'section-result';
        passwordResult.textContent = 'Checking password securely...';

        try {
            const response = await fetch('/api/password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password: passwordInput.value })
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Password check failed.');

            passwordResult.className = data.isPwned
                ? 'section-result badge-danger'
                : 'section-result badge-safe';
            passwordResult.textContent = data.isPwned
                ? `Password found in breach data ${data.count} time(s). Change it immediately.`
                : 'Password was not found in the checked breach database.';
        } catch (error) {
            passwordResult.className = 'section-result badge-danger';
            passwordResult.textContent = `Error: ${error.message}`;
        }
    });

});

function renderBreachItems(breaches, lookupContext) {
    return breaches.map((breach, index) => `
        <li class="breach-item">
            <strong>${escapeHtml(breach)}</strong>
            <button type="button" class="breach-details-button" data-lookup-context="${lookupContext}" data-breach-index="${index}">Details</button>
        </li>
    `).join('');
}

function getBreachSource(breachName, sources) {
    const normalizedName = breachName.toLowerCase();
    if ((sources.leakCheck || []).some(name => String(name).toLowerCase() === normalizedName)) {
        return 'leakcheck';
    }
    return 'xposedornot';
}

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    })[character]);
}

function flattenDetailRows(value, prefix = '') {
    if (Array.isArray(value)) {
        const isScalarArray = value.every(item => item === null || ['string', 'number', 'boolean'].includes(typeof item));
        if (isScalarArray) return [[prefix || 'Details', value]];
        return value.flatMap((item, index) => flattenDetailRows(item, `${prefix} ${index + 1}`.trim()));
    }

    if (value && typeof value === 'object') {
        return Object.entries(value).flatMap(([key, nestedValue]) => {
            const label = key
                .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
                .replace(/[_-]/g, ' ')
                .replace(/^\w/, character => character.toUpperCase());
            return flattenDetailRows(nestedValue, [prefix, label].filter(Boolean).join(' / '));
        });
    }

    return prefix ? [[prefix, value]] : [];
}

function formatDetailValue(value) {
    if (Array.isArray(value)) {
        return value.length ? value.map(formatDetailValue).join(', ') : 'Not provided';
    }
    if (value && typeof value === 'object') {
        return Object.entries(value)
            .map(([key, nestedValue]) => `${key}: ${formatDetailValue(nestedValue)}`)
            .join('; ');
    }
    return value === null || value === undefined || value === '' ? 'Not provided' : String(value);
}