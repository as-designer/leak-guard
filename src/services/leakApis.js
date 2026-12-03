export async function checkBreaches(query) {
    const cleanQuery = query.trim().toLowerCase();
    const mergedBreaches = new Map();
    const leakCheckBreaches = [];
    const xposedBreaches = [];

    const addBreaches = (target, value) => {
        if (!value) return;

        if (Array.isArray(value)) {
            value.forEach(item => addBreaches(target, item));
            return;
        }

        if (typeof value === 'string') {
            const name = value.trim();
            if (name) {
                target.push(name);
                const key = name.toLowerCase();
                if (!mergedBreaches.has(key)) mergedBreaches.set(key, name);
            }
            return;
        }

        if (typeof value === 'object') {
            const name = value.Name || value.name || value.Title || value.title || value.breachName || value.BreachName;
            if (name) {
                addBreaches(target, String(name));
            } else {
                Object.values(value).forEach(item => addBreaches(target, item));
            }
        }
    };

    const encodedQuery = encodeURIComponent(cleanQuery);

    let leakCheckRawResponse = '';
    let xposedRawResponse = '';

    try {
        const leakCheckResponse = await fetch(`https://leakcheck.io/api/public?check=${encodedQuery}`);
        leakCheckRawResponse = await leakCheckResponse.text();
        console.log('[Raw Response] LeakCheck:', leakCheckRawResponse);

        if (leakCheckResponse.ok) {
            const leakCheckData = JSON.parse(leakCheckRawResponse);
            if (leakCheckData?.success) {
                addBreaches(leakCheckBreaches, leakCheckData.sources);
            }
        }
    } catch (error) {
        console.error('LeakCheck lookup failed:', error.message);
    }

    try {
        const xposedResponse = await fetch(`https://api.xposedornot.com/v1/check-email/${encodedQuery}`);
        xposedRawResponse = await xposedResponse.text();
        console.log('[Raw Response] XposedOrNot:', xposedRawResponse);

        if (xposedResponse.ok) {
            const xposedData = JSON.parse(xposedRawResponse);
            addBreaches(xposedBreaches, xposedData?.breaches);
            addBreaches(xposedBreaches, xposedData?.ExposedBreaches);
            addBreaches(xposedBreaches, xposedData?.ExposedBreaches?.breaches);
        }
    } catch (error) {
        console.error('XposedOrNot lookup failed:', error.message);
    }

    const breaches = Array.from(mergedBreaches.values());

    return {
        query: cleanQuery,
        breachCount: breaches.length,
        breaches,
        riskScore: breaches.length > 0 ? Math.min(100, 40 + breaches.length * 10) : 0,
        sources: {
            leakCheck: [...new Set(leakCheckBreaches)],
            xposedOrNot: [...new Set(xposedBreaches)]
        },
        rawResponses: {
            leakCheck: leakCheckRawResponse,
            xposedOrNot: xposedRawResponse
        }
    };
}

export async function checkPasswordPwned(plainPassword) {
    const { createHash } = await import('crypto');
    const sha1Hash = createHash('sha1').update(plainPassword).digest('hex').toUpperCase();
    const prefix = sha1Hash.slice(0, 5);
    const suffix = sha1Hash.slice(5);

    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
    if (!response.ok) {
        throw new Error('Failed to query Pwned Passwords service.');
    }

    const textData = await response.text();
    const matchingLine = textData.split('\n').find(line => line.trim().split(':')[0] === suffix);
    const count = matchingLine ? Number.parseInt(matchingLine.trim().split(':')[1], 10) || 0 : 0;

    return { isPwned: count > 0, count };
}