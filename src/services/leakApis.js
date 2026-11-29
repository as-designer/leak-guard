import crypto from 'crypto';

/**
 * Scan an email or username across multiple free threat intelligence APIs
 * and merge the results into a single unified list.
 */
export async function checkBreaches(query) {
    const cleanQuery = query.trim().toLowerCase();
    let breachesSet = new Set();
    let riskScore = 0;

    // 1. Fetch from XposedOrNot API
    try {
        const xorRes = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(cleanQuery)}`);
        if (xorRes.ok) {
            const xorData = await xorRes.json();
            if (xorData.ExposedBreaches?.breaches) {
                // XposedOrNot sometimes returns nested arrays or string arrays
                const rawXor = xorData.ExposedBreaches.breaches;
                const flatXor = Array.isArray(rawXor) ? rawXor.flat() : [rawXor];
                flatXor.forEach(b => breachesSet.add(b));
            }
            if (xorData.Risk?.risk) {
                riskScore = Math.max(riskScore, xorData.Risk.risk);
            }
        }
    } catch (err) {
        console.error("XposedOrNot API fetch error:", err.message);
    }

    // 2. Fetch from LeakCheck Public API (Correct endpoint: https://leakcheck.io/api/public?check=...)
    try {
        const lcRes = await fetch(`https://leakcheck.io/api/public?check=${encodeURIComponent(cleanQuery)}`);
        if (lcRes.ok) {
            const lcData = await lcRes.json();
            if (lcData.success && lcData.sources && Array.isArray(lcData.sources)) {
                lcData.sources.forEach(s => {
                    const sourceName = typeof s === 'string' ? s : (s.name || JSON.stringify(s));
                    breachesSet.add(sourceName);
                });
                if (breachesSet.size > 0 && riskScore === 0) {
                    riskScore = 45; // Baseline risk flag if found in secondary lists
                }
            }
        }
    } catch (err) {
        console.error("LeakCheck Public API fetch error:", err.message);
    }

    const breaches = Array.from(breachesSet);

    return {
        query: cleanQuery,
        breachCount: breaches.length,
        breaches,
        riskScore: riskScore || (breaches.length > 0 ? 50 : 0)
    };
}

/**
 * Audit a password securely using the HIBP Pwned Passwords API via k-anonymity.
 */
export async function checkPasswordPwned(plainPassword) {
    const shasum = crypto.createHash('sha1');
    shasum.update(plainPassword);
    const sha1Hash = shasum.digest('hex').toUpperCase();

    const prefix = sha1Hash.slice(0, 5);
    const suffix = sha1Hash.slice(5);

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

    return { isPwned, count: pwnCount };
}