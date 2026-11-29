import crypto from 'crypto';

/**
 * Scan an email or username across XposedOrNot and LeakCheck Public APIs.
 * Both are keyless and free for public threat intelligence.
 */
export async function checkBreaches(query) {
    const cleanQuery = query.trim().toLowerCase();
    let breaches = [];
    let riskScore = 0;

    // 1. Fetch from XposedOrNot API
    try {
        const xorRes = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(cleanQuery)}`);
        if (xorRes.ok) {
            const xorData = await xorRes.json();
            if (xorData.ExposedBreaches?.breaches) {
                breaches = [...new Set([...breaches, ...xorData.ExposedBreaches.breaches])];
            }
            if (xorData.Risk?.risk) {
                riskScore = Math.max(riskScore, xorData.Risk.risk);
            }
        }
    } catch (err) {
        console.error("XposedOrNot API fetch error:", err.message);
    }

    // 2. Fetch from LeakCheck Public API
    try {
        const lcRes = await fetch(`https://leakcheck.io/api/public?check=${encodeURIComponent(cleanQuery)}`);
        if (lcRes.ok) {
            const lcData = await lcRes.json();
            if (lcData.success && lcData.sources && Array.isArray(lcData.sources)) {
                const lcBreaches = lcData.sources.map(s => s.name || s);
                breaches = [...new Set([...breaches, ...lcBreaches])];
                if (breaches.length > 0 && riskScore === 0) {
                    riskScore = 40; // Default baseline risk metric if flagged
                }
            }
        }
    } catch (err) {
        console.error("LeakCheck Public API fetch error:", err.message);
    }

    return {
        query: cleanQuery,
        breachCount: breaches.length,
        breaches,
        riskScore
    };
}

/**
 * Audit a password securely using the HIBP Pwned Passwords API via k-anonymity.
 * Only the first 5 characters of the SHA-1 hash are sent externally.
 */
export async function checkPasswordPwned(plainPassword) {
    // Generate SHA-1 hash locally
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