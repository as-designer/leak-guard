import express from 'express';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import { checkBreaches, checkPasswordPwned } from './src/services/leakApis.js';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// --- API ENDPOINT: MAIN BREACH & AI SCANNER ---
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
            rawResponses: scanResult.rawResponses,
            actionPlan: breaches.length > 0
                ? '- Change passwords for affected accounts.\n- Enable two-factor authentication.\n- Monitor for unusual account activity.'
                : '- No known public leaks were found.\n- Use unique passwords for every account.\n- Enable two-factor authentication.'
        };

        res.json(payload);

    } catch (error) {
        console.error('Scan processing error:', error);
        res.status(500).json({ error: 'Internal server error while executing threat scan.' });
    }
});

// --- API ENDPOINT: PASSWORD K-ANONYMITY AUDIT ---
app.post('/api/password', async (req, res) => {
    const { password } = req.body;

    if (!password) {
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

app.listen(PORT, () => {
    console.log(`LeakGuard server running at http://localhost:${PORT}`);
});