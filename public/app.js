document.addEventListener('DOMContentLoaded', () => {
    // Tab Switching Logic
    const navLinks = document.querySelectorAll('nav a');
    const tabContents = document.querySelectorAll('.tab-content');

    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const targetTab = link.getAttribute('data-tab');

            navLinks.forEach(l => {
                l.classList.remove('active');
                l.setAttribute('aria-selected', 'false');
            });
            tabContents.forEach(t => t.classList.remove('active'));

            link.classList.add('active');
            link.setAttribute('aria-selected', 'true');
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
    let resultsAnimation = null;
    let latestResultsRequest = 0;

    const renderResults = markup => {
        resultsAnimation?.destroy();
        resultsAnimation = null;
        resultsContainer.setAttribute('aria-busy', 'false');
        resultsContainer.innerHTML = markup;
    };

    const showResultsLoading = message => {
        resultsAnimation?.destroy();
        resultsAnimation = null;
        resultsContainer.setAttribute('aria-busy', 'true');
        resultsContainer.replaceChildren();

        const loading = document.createElement('section');
        loading.className = 'results-loading';
        loading.setAttribute('aria-label', 'Lookup in progress');
        const animationContainer = document.createElement('div');
        animationContainer.className = 'results-loading-animation';
        animationContainer.setAttribute('aria-hidden', 'true');
        const title = document.createElement('h2');
        title.className = 'results-loading-title';
        title.textContent = 'Checking breach records';
        const status = document.createElement('p');
        status.className = 'results-loading-message';
        status.textContent = message;
        loading.append(animationContainer, title, status);
        resultsContainer.append(loading);

        if (window.lottie) {
            resultsAnimation = window.lottie.loadAnimation({
                container: animationContainer,
                renderer: 'svg',
                loop: true,
                autoplay: true,
                path: '/animations/loading.json'
            });
            resultsAnimation.addEventListener('data_failed', () => {
                animationContainer.textContent = 'Animation unavailable';
            });
        } else {
            animationContainer.textContent = 'Loading animation unavailable';
        }
    };

    const beginResultsRequest = message => {
        const requestId = ++latestResultsRequest;
        showResultsLoading(message);
        return requestId;
    };

    const isLatestResultsRequest = requestId => requestId === latestResultsRequest;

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

        const requestId = beginResultsRequest('Searching for matching account records.');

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
            if (!isLatestResultsRequest(requestId)) return;

            detailContexts.account = {
                query: data.query,
                sources: data.sources || {},
                breaches: data.breaches || []
            };

            // Render Results
            const safeQuery = escapeHtml(data.query);
            if (data.breachCount === 0) {
                renderResults(`
          <div class="card">
            <h3>Scan Result for: <code>${safeQuery}</code></h3>
            <p class="badge-safe">No public data breaches found! Your account looks secure.</p>
          </div>
        `);
            } else {
                const breachListHtml = renderBreachItems(data.breaches, 'account');
            renderResults(`
          <div class="card">
            <h3>Scan Result for: <code>${safeQuery}</code></h3>
            <p class="badge-danger">Found in ${data.breachCount} unique breach(es):</p>
            <ul style="margin-top: 0.75rem; padding-left: 1.25rem; color: var(--text-muted);">
              ${breachListHtml}
            </ul>
          </div>
        `);
            }

        } catch (err) {
            if (isLatestResultsRequest(requestId)) {
                renderResults(`<p class="badge-danger">Error: ${escapeHtml(err.message)}</p>`);
            }
        }
    });

    mobileBtn.addEventListener('click', async () => {
        if (!validateMobile(true)) return;
        const mobile = mobileInput.value.trim();
        clearValidation(mobileResult);
        const requestId = beginResultsRequest('Searching LeakCheck for matching mobile records.');

        try {
            const response = await fetch('/api/check-phone', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ phone: mobile })
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Phone check failed.');
            if (!isLatestResultsRequest(requestId)) return;

            detailContexts.phone = {
                query: data.query,
                sources: data.sources || { leakCheck: data.breaches || [], xposedOrNot: [] },
                breaches: data.breaches || []
            };

            if (data.breachCount === 0) {
                renderResults(`
                    <div class="card">
                        <h3>Scan Result for: <code>${escapeHtml(data.query)}</code></h3>
                        <p class="badge-safe">No public data breaches found for this mobile number.</p>
                    </div>
                `);
            } else {
                const breachListHtml = renderBreachItems(data.breaches, 'phone');
                renderResults(`
                    <div class="card">
                        <h3>Scan Result for: <code>${escapeHtml(data.query)}</code></h3>
                        <p class="badge-danger">Found in ${data.breachCount} unique breach(es):</p>
                        <ul style="margin-top: 0.75rem; padding-left: 1.25rem; color: var(--text-muted);">
                            ${breachListHtml}
                        </ul>
                    </div>
                `);
            }
        } catch (error) {
            if (isLatestResultsRequest(requestId)) {
                renderResults(`<p class="badge-danger">Error: ${escapeHtml(error.message)}</p>`);
            }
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
        passwordBtn.disabled = true;
        clearValidation(passwordResult);
        const requestId = beginResultsRequest('Checking against known compromised-password records.');

        try {
            const response = await fetch('/api/password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password: passwordInput.value })
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Password check failed.');
            if (!isLatestResultsRequest(requestId)) return;

            renderResults(`
                <article class="card audit-result-card">
                    <p class="section-kicker">PASSWORD AUDIT</p>
                    <h2>${data.isPwned ? 'This password has appeared in breach data' : 'No match found in this password database'}</h2>
                    <p class="${data.isPwned ? 'badge-danger' : 'badge-safe'}">
                        ${data.isPwned
                            ? `Found ${Number(data.count).toLocaleString()} time(s). Change it anywhere you use it.`
                            : 'No known matches were returned for this password.'}
                    </p>
                    <p class="result-explanation">Your password is not shown here. Only the first five characters of its SHA-1 hash were sent to the lookup service; the remainder was compared locally.</p>
                </article>
            `);
        } catch (error) {
            if (isLatestResultsRequest(requestId)) {
                renderResults(`<p class="badge-danger">Password audit failed: ${escapeHtml(error.message)}</p>`);
            }
        } finally {
            passwordInput.value = '';
            passwordBtn.disabled = false;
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