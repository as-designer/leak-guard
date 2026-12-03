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
    const breachDetailsDialog = document.getElementById('breachDetailsDialog');
    const breachDetailsTitle = document.getElementById('breachDetailsTitle');
    const breachDetailsContent = document.getElementById('breachDetailsContent');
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
        clearValidation(mobileResult);
        resultsContainer.innerHTML = '<p style="color: var(--text-muted);">Checking mobile number against LeakCheck...</p>';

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
                resultsContainer.innerHTML = `
                    <div class="card">
                        <h3>Scan Result for: <code>${escapeHtml(data.query)}</code></h3>
                        <p class="badge-safe">No public data breaches found for this mobile number.</p>
                    </div>
                `;
            } else {
                const breachListHtml = renderBreachItems(data.breaches, 'phone');
                resultsContainer.innerHTML = `
                    <div class="card">
                        <h3>Scan Result for: <code>${escapeHtml(data.query)}</code></h3>
                        <p class="badge-danger">Found in ${data.breachCount} unique breach(es):</p>
                        <ul style="margin-top: 0.75rem; padding-left: 1.25rem; color: var(--text-muted);">
                            ${breachListHtml}
                        </ul>
                    </div>
                `;
            }
        } catch (error) {
            resultsContainer.innerHTML = `<p style="color: var(--danger);">Error: ${escapeHtml(error.message)}</p>`;
        }
    });

    document.addEventListener('click', async (event) => {
        const button = event.target.closest('.breach-details-button');
        if (!button) return;

        const context = detailContexts[button.dataset.lookupContext];
        const index = Number(button.dataset.breachIndex);
        const breachName = context?.breaches[index];
        if (!context || !breachName) return;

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

            if (source === 'xposedornot') {
                console.log('[Breach Details] XposedOrNot full analytics response:', details.analytics);
            } else {
                console.log('[Breach Details] LeakCheck details:', details);
            }
            renderBreachDetails(details, source, breachDetailsTitle, breachDetailsContent);
            breachDetailsDialog.showModal();
        } catch (error) {
            console.error('[Breach Details] Lookup failed:', error);
            breachDetailsTitle.textContent = 'Breach details unavailable';
            breachDetailsContent.replaceChildren();
            const message = document.createElement('p');
            message.className = 'badge-danger';
            message.textContent = error.message;
            breachDetailsContent.append(message);
            breachDetailsDialog.showModal();
        } finally {
            button.disabled = false;
            button.textContent = 'Details';
        }
    });

    document.getElementById('closeBreachDetails').addEventListener('click', () => breachDetailsDialog.close());
    breachDetailsDialog.addEventListener('click', event => {
        if (event.target === breachDetailsDialog) breachDetailsDialog.close();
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

            console.groupCollapsed('[Password Audit] Processing steps');
            (data.steps || []).forEach((step, index) => {
                console.info(`${index + 1}. ${step}`);
            });
            console.groupEnd();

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

function renderBreachDetails(details, source, title, content) {
    title.textContent = `${details.source} breach details`;
    content.replaceChildren();
    const detailGrid = document.createElement('dl');
    detailGrid.className = 'breach-detail-grid';

    const addRow = (label, value, options = {}) => {
        const row = document.createElement('div');
        row.className = 'breach-detail-row';
        const term = document.createElement('dt');
        term.textContent = label;
        const description = document.createElement('dd');

        if (options.chips) {
            const values = Array.isArray(value)
                ? value
                : String(value || '').split(';');
            const chipList = document.createElement('div');
            chipList.className = 'exposed-field-list';
            values.map(item => String(item).trim()).filter(Boolean).forEach(item => {
                const chip = document.createElement('span');
                chip.className = 'exposed-field-chip';
                chip.textContent = item;
                chipList.append(chip);
            });
            if (!chipList.childElementCount) chipList.textContent = 'Not provided';
            description.append(chipList);
        } else if (options.assessment) {
            const badge = document.createElement('span');
            badge.className = `password-risk-badge ${getLeakRiskClass(value?.level)}`;
            badge.textContent = value
                ? `${value.level} risk (${value.score}/100)`
                : 'Unknown';
            description.append(badge);
        } else if (options.risk) {
            const risk = getPasswordRiskStatus(value?.risk_label);
            const badge = document.createElement('span');
            badge.className = `password-risk-badge ${risk.className}`;
            const score = Number.isFinite(Number(value?.risk_score)) ? Number(value.risk_score) : null;
            badge.textContent = score === null
                ? risk.label
                : `${risk.label} (${score}/100)`;
            description.append(badge);
        } else {
            description.textContent = formatDetailValue(value);
        }

        row.append(term, description);
        detailGrid.append(row);
    };

    if (source === 'leakcheck') {
        addRow('Breach name', details.name);
        addRow('Date', details.date);
        addRow('Exposed fields', details.fields, { chips: true });
        addRow('Estimated risk', details.riskAssessment, { assessment: true });
    } else {
        const record = details.selectedBreach || {};
        addRow('Breach', record.breach);
        addRow('Domain', record.domain);
        addRow('Year exposed', record.xposed_date);
        addRow('Exposed data', record.xposed_data, { chips: true });
        addRow('Risk', record, { risk: true });
        addRow('Details', record.details);
    }

    content.append(detailGrid);
}

function getLeakRiskClass(level) {
    if (level === 'High') return 'risk-high';
    if (level === 'Moderate') return 'risk-moderate';
    if (level === 'Low') return 'risk-protected';
    return 'risk-unknown';
}

function getPasswordRiskStatus(value) {
    const risk = String(value || '').toLowerCase();
    const className = /critical|high|plain.?text|clear.?text|unhashed|weak|unsafe/.test(risk)
        ? 'risk-high'
        : /bcrypt|scrypt|argon|salted|encrypted|protected|secure|low/.test(risk)
            ? 'risk-protected'
            : 'risk-unknown';
    return { label: value ? String(value) : 'Unknown', className };
}