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

// In-memory cache to prevent hitting external rate limits during judging
const responseCache = new Map();

// --- API ENDPOINT: MAIN BREACH & AI SCANNER ---
app.post('/api/check', async (req, res) => {
    const { query } = req.body;

    if (!query) {
        return res.status(400).json({ error: 'Please provide an email address or username to scan.' });
    }

    const cleanQuery = query.trim().toLowerCase();

    // Check cache first
    if (responseCache.has(cleanQuery)) {
        return res.json(responseCache.get(cleanQuery));
    }

    try {
        // 1. Fetch threat data using the modular leakApis service
        const scanResult = await checkBreaches(cleanQuery);
        const { breaches, riskScore } = scanResult;

        // 2. Generate AI Action Plan with Groq (Primary) & Gemini (Backup Fallback)
        let actionPlan = "• Immediately update passwords across all sensitive accounts.\n• Activate Two-Factor Authentication (2FA) via an authenticator app.\n• Monitor accounts for unexpected login alerts or activity.";

        const aiPrompt = breaches.length > 0
            ? `A user's account was found in these data breaches: ${JSON.stringify(breaches.slice(0, 6))}. Provide 3 short, high-priority, actionable cybersecurity remediation steps in clean bullet points for a teenager/young adult.`
            : `An email was scanned and found safe with no public data leaks. Provide 3 short, best-practice digital hygiene tips for staying secure online.`;

        let aiSuccess = false;

        // Try Groq (llama-3.3-70b-versatile)
        if (process.env.GROQ_API_KEY) {
            try {
                const groqRes = await fetch("https://api.groq.com/openai/v1/chat/completions", {
                    method: "POST",
                    headers: {
                        "Authorization": `Bearer ${process.env.GROQ_API_KEY}`,
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        model: "llama-3.3-70b-versatile",
                        messages: [{ role: "user", content: aiPrompt }]
                    })
                });

                if (groqRes.ok) {
                    const groqd = await groqRes.json();
                    actionPlan = groqd.choices[0].message.content;
                    aiSuccess = true;
                }
            } catch (err) {
                console.log("Groq API timeout/error, attempting fallback AI...");
            }
        }

        // Fallback to Google Gemini if Groq is unavailable
        if (!aiSuccess && process.env.GEMINI_API_KEY) {
            try {
                const geminiRes = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        contents: [{ parts: [{ text: aiPrompt }] }]
                    })
                });

                if (geminiRes.ok) {
                    const gemd = await geminiRes.json();
                    actionPlan = gemd.candidates[0].content.parts[0].text;
                }
            } catch (err) {
                console.log("Gemini fallback skipped, using default protocol.");
            }
        }

        const payload = {
            success: true,
            query: cleanQuery,
            breachCount: breaches.length,
            breaches,
            riskScore,
            actionPlan
        };

        responseCache.set(cleanQuery, payload);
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