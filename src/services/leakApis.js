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

export async function checkPhoneBreaches(phone) {
    const cleanPhone = phone.trim();
    const response = await fetch(`https://leakcheck.io/api/public?check=${encodeURIComponent(cleanPhone)}`);
    const rawResponse = await response.text();
    if (!response.ok) throw new Error('LeakCheck phone lookup failed.');

    const data = JSON.parse(rawResponse);
    const sources = Array.isArray(data?.sources) ? data.sources : [];
    const breaches = [...new Set(sources.map(item => {
        if (typeof item === 'string') return item.trim();
        return String(item?.name || item?.Name || item?.title || item?.Title || '').trim();
    }).filter(Boolean))];

    return {
        query: cleanPhone,
        breachCount: breaches.length,
        breaches,
        sources: { leakCheck: breaches, xposedOrNot: [] },
        rawResponse
    };
}

export async function checkPasswordPwned(plainPassword) {
    const steps = [
        'Received password for server-side audit; the raw value is not logged.',
    ];
    const { createHash } = await import('crypto');
    const sha1Hash = createHash('sha1').update(plainPassword).digest('hex').toUpperCase();
    steps.push('Generated the 40-character uppercase SHA-1 hash in memory; the hash is not logged.');
    const prefix = sha1Hash.slice(0, 5);
    const suffix = sha1Hash.slice(5);
    steps.push('Split the hash into a 5-character prefix and 35-character suffix; neither value is logged.');

    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
        method: 'GET',
        headers: {
            'User-Agent': 'LeakGuard-Password-Audit'
        }
    });
    if (!response.ok) {
        throw new Error('Failed to query Pwned Passwords service.');
    }
    steps.push('Sent a GET request to the Pwned Passwords range endpoint with a custom User-Agent and no API key.');

    const textData = await response.text();
    const matchingLine = textData.split('\n').find(line => line.trim().split(':')[0].toUpperCase() === suffix);
    const count = matchingLine ? Number.parseInt(matchingLine.trim().split(':')[1], 10) || 0 : 0;
    steps.push(count > 0
        ? `Compared the suffix locally; a match was found ${count} time(s). The suffix is not logged.`
        : 'Compared the suffix locally; no match was found. The suffix is not logged.');

    return { isPwned: count > 0, count, steps };
}

export async function getBreachDetails(query, breachName, source) {
    const encodedQuery = encodeURIComponent(query.trim().toLowerCase());

    if (source === 'leakcheck') {
        const response = await fetch(`https://leakcheck.io/api/public?check=${encodedQuery}`);
        const responseText = await response.text();
        if (!response.ok) throw new Error('LeakCheck details request failed.');

        const data = JSON.parse(responseText);
        const sources = Array.isArray(data?.sources) ? data.sources : [];
        const matched = sources.find(item => {
            const name = typeof item === 'string'
                ? item
                : item?.name || item?.Name || item?.title || item?.Title;
            return String(name || '').toLowerCase() === breachName.trim().toLowerCase();
        });

        if (!matched) throw new Error('No LeakCheck details were returned for this breach.');

        const record = typeof matched === 'string' ? { name: matched } : matched;
        const breachDate = record.date || record.Date || record.breach_date || record.BreachDate || 'Not provided';
        const exposedFields = record.fields || record.Fields || record.compromised_fields || record.CompromisedFields || data.fields || data.Fields || [];
        return {
            source: 'LeakCheck',
            name: record.name || record.Name || record.title || record.Title || breachName,
            date: breachDate,
            fields: exposedFields,
            riskAssessment: calculateLeakCheckRisk(exposedFields, breachDate),
            raw: record
        };
    }

    if (source === 'xposedornot') {
        const response = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodedQuery}`);
        const responseText = await response.text();
        if (!response.ok) throw new Error('XposedOrNot details request failed.');

        const analytics = JSON.parse(responseText);
        const breachDetails = analytics?.ExposedBreaches?.breaches_details;
        const records = Array.isArray(breachDetails) ? breachDetails : breachDetails ? [breachDetails] : [];
        const selected = records.find(record => {
            const name = record?.breach || record?.name || record?.Name;
            return String(name || '').trim().toLowerCase() === breachName.trim().toLowerCase();
        });

        if (!selected) throw new Error('No matching XposedOrNot breach details were returned.');

        const riskMetrics = Array.isArray(analytics?.BreachMetrics?.risk)
            ? analytics.BreachMetrics.risk[0]
            : analytics?.BreachMetrics?.risk;
        const riskLabel = analytics?.risk?.risk_label
            || analytics?.Risk?.risk_label
            || analytics?.ExposedBreaches?.risk?.risk_label
            || riskMetrics?.risk_label
            || selected?.risk?.risk_label
            || selected?.password_risk
            || '';
        const riskScore = analytics?.risk?.risk_score
            ?? analytics?.Risk?.risk_score
            ?? analytics?.ExposedBreaches?.risk?.risk_score
            ?? riskMetrics?.risk_score
            ?? selected?.risk?.risk_score
            ?? null;

        return {
            source: 'XposedOrNot',
            breachName,
            analytics,
            selectedBreach: {
                breach: selected.breach || selected.name || selected.Name || breachName,
                domain: selected.domain || '',
                xposed_date: selected.xposed_date || '',
                xposed_data: selected.xposed_data || '',
                risk_label: riskLabel,
                risk_score: riskScore,
                details: selected.details || ''
            }
        };
    }

    throw new Error('Unknown breach data source.');
}

function calculateLeakCheckRisk(fields, breachDate) {
    const fieldNames = (Array.isArray(fields) ? fields : String(fields || '').split(/[;,]/))
        .map(field => String(field).trim().toLowerCase())
        .filter(Boolean);
    let fieldScore = 0;

    for (const field of fieldNames) {
        if (/password|credential|secret|token|authentication/.test(field)) {
            fieldScore += 35;
        } else if (/payment|financial|bank|credit.?card|debit.?card/.test(field)) {
            fieldScore += 30;
        } else if (/social.?security|ssn|passport|national.?id|government.?id|tax.?id/.test(field)) {
            fieldScore += 30;
        } else if (/email|phone|address|date.?of.?birth|birth|username|ip.?address/.test(field)) {
            fieldScore += 12;
        } else {
            fieldScore += 6;
        }
    }

    const parsedDate = Date.parse(`${breachDate}-01`);
    const ageInYears = Number.isNaN(parsedDate)
        ? null
        : Math.max(0, (Date.now() - parsedDate) / (365.25 * 24 * 60 * 60 * 1000));
    const recencyScore = ageInYears === null
        ? 0
        : ageInYears <= 1 ? 30
            : ageInYears <= 3 ? 24
                : ageInYears <= 5 ? 18
                    : ageInYears <= 10 ? 12
                        : 6;
    const score = Math.min(100, Math.min(70, fieldScore) + recencyScore);

    return {
        score,
        level: score >= 70 ? 'High' : score >= 40 ? 'Moderate' : 'Low',
        fieldScore: Math.min(70, fieldScore),
        recencyScore
    };
}