import crypto from 'crypto';

export async function checkBreaches(query) {
    const cleanQuery = query.trim().toLowerCase();
    let breachesSet = new Set();
    let riskScore = 0;

    console.log(`\n========================================`);
    console.log(`🔍 [LeakGuard] Starting scan for: "${cleanQuery}"`);
    console.log(`========================================`);

    // 1. XposedOrNot API
    try {
        const xorUrl = `https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(cleanQuery)}`;
        console.log(`📡 Fetching XposedOrNot...`);
        const xorRes = await fetch(xorUrl);

        console.log(`📥 XposedOrNot status: ${xorRes.status}`);
        if (xorRes.ok) {
            const xorData = await xorRes.json();
            console.log(`📦 XposedOrNot Data received:`, JSON.stringify(xorData).substring(0, 200) + '...');

            if (xorData.ExposedBreaches?.breaches) {
                const rawXor = xorData.ExposedBreaches.breaches;
                const flatXor = Array.isArray(rawXor) ? rawXor.flat() : [rawXor];
                flatXor.forEach(b => breachesSet.add(b));
            }
            if (xorData.Risk?.risk) {
                riskScore = Math.max(riskScore, xorData.Risk.risk);
            }
        } else {
            const errText = await xorRes.text();
            console.log(`⚠️ XposedOrNot error body:`, errText);
        }
    } catch (err) {
        console.error("❌ XposedOrNot fetch exception:", err.message);
    }

    // 2. LeakCheck Public API
    try {
        const lcUrl = `https://leakcheck.io/api/public?check=${encodeURIComponent(cleanQuery)}`;
        console.log(`📡 Fetching LeakCheck Public API...`);
        const lcRes = await fetch(lcUrl);

        console.log(`📥 LeakCheck status: ${lcRes.status}`);
        if (lcRes.ok) {
            const lcData = await lcRes.json();
            console.log(`📦 LeakCheck Data received:`, JSON.stringify(lcData).substring(0, 200) + '...');

            if (lcData.success && lcData.sources && Array.isArray(lcData.sources)) {
                lcData.sources.forEach(s => {
                    const sourceName = typeof s === 'string' ? s : (s.name || JSON.stringify(s));
                    breachesSet.add(sourceName);
                });
                if (breachesSet.size > 0 && riskScore === 0) {
                    riskScore = 40;
                }
            }
        } else {
            const errText = await lcRes.text();
            console.log(`⚠️ LeakCheck error body:`, errText);
        }
    } catch (err) {
        console.error("❌ LeakCheck fetch exception:", err.message);
    }

    // 3. Have I Been Pwned (HIBP) Account Breach Lookup
    if (process.env.HIBP_API_KEY) {
        try {
            const hibpUrl = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(cleanQuery)}?truncateResponse=false`;
            console.log(`📡 Fetching HIBP Breached Account API...`);

            const hibpRes = await fetch(hibpUrl, {
                headers: {
                    "hibp-api-key": process.env.HIBP_API_KEY.trim(),
                    "user-agent": "LeakGuard-Hackathon-Tool"
                }
            });

            console.log(`📥 HIBP status: ${hibpRes.status}`);
            if (hibpRes.ok) {
                const hibpData = await hibpRes.json();
                console.log(`📦 HIBP Data received:`, JSON.stringify(hibpData).substring(0, 200) + '...');

                if (Array.isArray(hibpData)) {
                    hibpData.forEach(b => {
                        const breachName = b.Name || b.Title || String(b);
                        breachesSet.add(breachName);
                    });
                }
            } else if (hibpRes.status === 404) {
                console.log(`ℹ️ HIBP: Account not found in HIBP database (404).`);
            } else {
                const errText = await hibpRes.text();
                console.log(`⚠️ HIBP error body:`, errText);
            }
        } catch (err) {
            console.error("❌ HIBP fetch exception:", err.message);
        }
    } else {
        console.log(`ℹ️ [Notice] HIBP_API_KEY is missing from your .env file. HIBP email check was skipped.`);
    }

    const breaches = Array.from(breachesSet);
    console.log(`✅ [Scan Finished] Total unique breaches found: ${breaches.length}`);
    console.log(`========================================\n`);

    return {
        query: cleanQuery,
        breachCount: breaches.length,
        breaches,
        riskScore: riskScore || (breaches.length > 0 ? 50 : 0)
    };
}

export async function checkPasswordPwned(plainPassword) {
    const shasum = crypto.createHash('sha1');
    shasum.update(plainPassword);
    const sha1Hash = shasum.digest('hex').toUpperCase();

    const prefix = sha1Hash.slice(0, 5);
    const suffix = sha1Hash.slice(5);

    console.log(`🔐 [Password Audit] Querying HIBP range for prefix: ${prefix}`);
    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
    if (!response.ok) {
        throw new Error('Failed to query Pwned Passwords service.');
    }

    const textData = await response.text();
    const lines = textData.split('\n');

    let isPwned = false;
    let pwnCount = 0;

    for (const line of lines) {
        const [hashSuffix, countStr] = line.trim().split(':');
        if (hashSuffix === suffix) {
            isPwned = true;
            pwnCount = parseInt(countStr, 10) || 0;
            break;
        }
    }

    console.log(`🔐 [Password Audit Result] Pwned: ${isPwned}, Count: ${pwnCount}`);
    return { isPwned, count: pwnCount };
}