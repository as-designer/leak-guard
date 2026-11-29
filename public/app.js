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
    const searchInput = document.getElementById('searchInput');
    const resultsContainer = document.getElementById('resultsContainer');
    const actionPlanText = document.getElementById('actionPlanText');

    searchBtn.addEventListener('click', async () => {
        const query = searchInput.value.trim();
        if (!query) {
            alert('Please enter an email address or username.');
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
            <p class="badge-safe">🛡️ No public data breaches found! Your account looks secure.</p>
          </div>
        `;
                actionPlanText.innerText = "No immediate remediation needed. Maintain strong, unique passwords and enable 2FA across your main accounts.";
            } else {
                let breachListHtml = data.breaches.map(b => `<li><strong>${b}</strong></li>`).join('');
                resultsContainer.innerHTML = `
          <div class="card">
            <h3>Scan Result for: <code>${data.query}</code></h3>
            <p class="badge-danger">⚠️ Found in ${data.breachCount} data breach(es):</p>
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
});