import express from 'express';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import { checkBreaches, checkPasswordPwned, getBreachDetails, checkPhoneBreaches } from './src/services/leakApis.js';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// --- API ENDPOINT: MAIN BREACH SCANNER ---
app.post('/api/check', async (req, res) => {
    const { query } = req.body;

    if (!query) {
        return res.status(400).json({ error: 'Please provide an email address or username to scan.' });
    }

    const cleanQuery = query.trim().toLowerCase();

    try {
        // 1. Fetch threat data using the modular leakApis service (No cache, live query)
        const scanResult = await checkBreaches(cleanQuery);
        const { breaches, riskScore } = scanResult;

        const payload = {
            success: true,
            query: cleanQuery,
            breachCount: breaches.length,
            breaches,
            riskScore,
            sources: scanResult.sources,
            rawResponses: scanResult.rawResponses
        };

        res.json(payload);

    } catch (error) {
        console.error('Scan processing error:', error);
        res.status(500).json({ error: 'Internal server error while executing threat scan.' });
    }
});

app.post('/api/check-phone', async (req, res) => {
    const { phone } = req.body;
    if (typeof phone !== 'string' || !/^\+?[0-9 ()-]{7,20}$/.test(phone.trim())) {
        return res.status(400).json({ error: 'Please provide a valid mobile number.' });
    }

    try {
        const result = await checkPhoneBreaches(phone);
        res.json(result);
    } catch (error) {
        console.error('Phone breach lookup failed:', error);
        res.status(502).json({ error: error.message || 'Could not check this mobile number.' });
    }
});

app.post('/api/password', async (req, res) => {
    const { password } = req.body;

    if (typeof password !== 'string' || password.length === 0) {
        return res.status(400).json({ error: 'Please provide a password to audit.' });
    }

    try {
        const result = await checkPasswordPwned(password);
        res.json(result);
    } catch (error) {
        console.error('Password audit error:', error);
        res.status(500).json({ error: 'Could not verify password securely.' });
    }
});

app.post('/api/breach-details', async (req, res) => {
    const { query, breachName, source } = req.body;
    if (typeof query !== 'string' || typeof breachName !== 'string' || !['leakcheck', 'xposedornot'].includes(source)) {
        return res.status(400).json({ error: 'A query, breach name, and supported source are required.' });
    }

    try {
        const details = await getBreachDetails(query, breachName, source);
        res.json(details);
    } catch (error) {
        console.error('Breach details lookup failed:', error);
        res.status(502).json({ error: error.message || 'Could not retrieve breach details.' });
    }
});

app.listen(PORT, () => {
    console.log(`LeakGuard server running at http://localhost:${PORT}`);
});