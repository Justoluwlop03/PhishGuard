/**
 * PhishGuard - Advanced Phishing URL Detection Engine
 * Client-side detection using heuristic analysis and pattern matching
 * No backend required - 100% browser-based security analysis
 */

// 
// INITIALIZATION
// 

document.addEventListener('DOMContentLoaded', initializeApp);

function initializeApp() {
    setupEventListeners();
    restoreThemePreference();
    initializeResultsState();
}

// 
// EVENT LISTENERS
//  

function setupEventListeners() {
    const analyzeBtn = document.getElementById('analyzeBtn');
    const urlInput = document.getElementById('urlInput');
    const resetBtn = document.getElementById('resetBtn');
    const exportBtn = document.getElementById('exportBtn');
    const themeToggle = document.getElementById('themeToggle');
    const quickTestBtns = document.querySelectorAll('.quick-test-btn');

    // Main analysis
    analyzeBtn.addEventListener('click', handleAnalyze);
    urlInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleAnalyze();
    });

    // Results actions
    resetBtn.addEventListener('click', resetResults);
    exportBtn.addEventListener('click', exportResults);

    // Theme toggle 
    themeToggle.addEventListener('click', toggleTheme);

    // Quick test buttons
    quickTestBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const url = btn.getAttribute('data-url');
            document.getElementById('urlInput').value = url;
            handleAnalyze();
        });
    });
}

// 
// CORE ANALYSIS FUNCTION
// 

function handleAnalyze() {
    const urlInput = document.getElementById('urlInput');
    const userInput = urlInput.value.trim();

    // Input validation
    if (!userInput) {
        alert('Please enter a URL to analyze');
        return;
    }

    // Show loading state
    showLoadingState();

    // Simulate brief processing delay for better UX
    setTimeout(() => {
        try {
            const result = analyzeURL(userInput);
            displayResults(result);
            storeLastAnalysis(result);
        } catch (error) {
            displayError(`Invalid URL: ${error.message}`);
        }
    }, 300);
}

function analyzeURL(userInput) {
    // Normalize and parse URL
    const normalizedInput = normalizeURL(userInput);
    const urlObj = parseURL(normalizedInput);

    // Initialize analysis data
    const analysis = {
        originalInput: userInput,
        normalizedURL: normalizedInput,
        parsedURL: urlObj,
        indicators: [],
        riskScore: 0,
        details: extractURLDetails(urlObj),
        timestamp: new Date().toISOString()
    };

    // Run all detection checks in priority order
    checkIPAddress(analysis);                    // High priority
    checkSpecialCharacters(analysis);            // High priority
    checkDomainReputation(analysis);             // High priority
    checkHomoglyphAttacks(analysis);             // High priority
    checkBrandImpersonation(analysis);           // High priority
    checkURLLength(analysis);
    checkSubdomains(analysis);
    checkURLShorteners(analysis);
    checkSuspiciousTLDs(analysis);
    checkHTTPSStatus(analysis);
    checkSuspiciousKeywords(analysis);
    checkEncodingEvasion(analysis);
    checkSimilarityToPopularDomains(analysis);

    // Calculate final risk score
    calculateRiskScore(analysis);

    return analysis;
}

//
// URL NORMALIZATION & PARSING
//

function normalizeURL(input) {
    let url = input.trim();

    // Add protocol if missing
    if (!url.match(/^https?:\/\//i)) {
        url = 'http://' + url;
    }

    return url;
}

function parseURL(urlString) {
    try {
        return new URL(urlString);
    } catch (error) {
        throw new Error('Malformed URL');
    }
}

function extractURLDetails(urlObj) {
    const details = {
        protocol: urlObj.protocol,
        domain: urlObj.hostname,
        port: urlObj.port || 'default',
        path: urlObj.pathname,
        query: urlObj.search,
        fullURL: urlObj.href,
        urlLength: urlObj.href.length
    };

    return details;
}

//
// DETECTION CHECKS - Each check adds indicators & risk score
//

/**
 * Check 1: URL Length Analysis
 * Excessive URLs often indicate obfuscation
 */
function checkURLLength(analysis) {
    const urlLength = analysis.details.fullURL.length;
    const SAFE_LENGTH = 75;
    const WARNING_LENGTH = 100;

    if (urlLength > WARNING_LENGTH) {
        analysis.indicators.push({
            name: 'Excessive URL Length',
            severity: 'high',
            weight: 15,
            description: `URL is ${urlLength} characters (typical safe length: <${SAFE_LENGTH})`,
            owasp: 'Obfuscated URLs are commonly used to disguise malicious destinations and bypass security filters'
        });
    } else if (urlLength > SAFE_LENGTH) {
        analysis.indicators.push({
            name: 'Long URL Length',
            severity: 'medium',
            weight: 8,
            description: `URL is ${urlLength} characters (caution threshold: ${SAFE_LENGTH})`,
            owasp: 'Longer URLs may contain hidden parameters or encoding used in phishing attacks'
        });
    }
}

/**
 * Check 2: IP Address Detection
 * Using IP instead of domain is a major red flag
 */
function checkIPAddress(analysis) {
    const hostname = analysis.parsedURL.hostname;
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;

    if (ipRegex.test(hostname)) {
        analysis.indicators.push({
            name: 'IP Address Instead of Domain',
            severity: 'high',
            weight: 25,
            description: `Direct IP address detected: ${hostname}`,
            owasp: 'Legitimate sites use registered domain names. Direct IP addresses bypass domain verification and are commonly used in phishing and malware delivery'
        });
    }
}

/**
 * Check 3: Subdomain Analysis
 * Excessive subdomains often hide malicious intent
 */
function checkSubdomains(analysis) {
    const hostname = analysis.parsedURL.hostname;
    const subdomainCount = hostname.split('.').length - 1; // TLD doesn't count as subdomain

    if (subdomainCount >= 5) {
        analysis.indicators.push({
            name: 'Excessive Subdomains',
            severity: 'high',
            weight: 20,
            description: `${subdomainCount} subdomains detected (typical: 1-2)`,
            owasp: 'Attackers use multiple subdomains to confuse users about the actual domain being accessed'
        });
    } else if (subdomainCount >= 3) {
        analysis.indicators.push({
            name: 'Multiple Subdomains',
            severity: 'medium',
            weight: 10,
            description: `${subdomainCount} subdomains detected (caution level: 3+)`,
            owasp: 'Complex subdomain structures may be used to obscure the true origin of content'
        });
    }
}

/**
 * Check 4: URL Shortener Detection
 * Shortened URLs hide true destination
 */
function checkURLShorteners(analysis) {
    const hostname = analysis.parsedURL.hostname;

    // Common URL shortener services
    const shortenerPatterns = [
        /bit\.ly/i,
        /tinyurl/i,
        /goo\.gl/i,
        /short\.link/i,
        /ow\.ly/i,
        /buff\.ly/i,
        /adf\.ly/i,
        /tiny\.cc/i,
        /url\.shortener/i,
        /tr\.im/i,
        /is\.gd/i,
        /mcaf\.ee/i
    ];

    const isShortener = shortenerPatterns.some(pattern => pattern.test(hostname));

    if (isShortener) {
        analysis.indicators.push({
            name: 'URL Shortener Detected',
            severity: 'high',
            weight: 22,
            description: `Shortened URL detected: ${hostname}`,
            owasp: 'URL shorteners hide the actual destination. Phishers use them to conceal malicious links and bypass email filters'
        });
    }
}

/**
 * Check 5: Special Characters Analysis
 * @ symbol and unusual patterns indicate spoofing
 */
function checkSpecialCharacters(analysis) {
    const fullURL = analysis.details.fullURL;
    const hostname = analysis.parsedURL.hostname;

    // Check for @ symbol (URL spoofing)
    if (fullURL.includes('@')) {
        analysis.indicators.push({
            name: 'URL Spoofing Character (@)',
            severity: 'high',
            weight: 25,
            description: 'URL contains @ character which can obscure actual destination',
            owasp: 'The @ character in URLs causes browsers to interpret the portion before it as credentials, obscuring the actual domain'
        });
    }

    // Check for excessive hyphens in domain (typosquatting)
    const domainHyphens = (hostname.match(/-/g) || []).length;
    if (domainHyphens >= 3) {
        analysis.indicators.push({
            name: 'Excessive Hyphens in Domain',
            severity: 'medium',
            weight: 12,
            description: `Domain contains ${domainHyphens} hyphens (suspicious: 3+)`,
            owasp: 'Multiple hyphens are often used in typosquatting attacks to create domains similar to legitimate ones'
        });
    }

    // Check for multiple dots (suspicious encoding)
    const dots = (fullURL.match(/\./g) || []).length;
    if (dots > 8) {
        analysis.indicators.push({
            name: 'Excessive Dots in URL',
            severity: 'medium',
            weight: 8,
            description: `URL contains ${dots} dots (typical: 2-4)`,
            owasp: 'Excessive dots can be used to confuse users about the actual domain structure'
        });
    }
}

/**
 * Check 6: Suspicious TLD Detection
 * New or unusual TLDs are often malicious
 */
function checkSuspiciousTLDs(analysis) {
    const hostname = analysis.parsedURL.hostname;
    const parts = hostname.split('.');
    const tld = parts[parts.length - 1].toLowerCase();

    // Suspicious TLDs
    const suspiciousTLDs = [
        'tk', 'ml', 'ga', 'cf',      // Free TLDs - highly abused
        'pw', 'top', 'download',     // High risk
        'date', 'review', 'stream',  // Commonly abused
        'zip', 'loan', 'men'         // Phishing-prone
    ];

    if (suspiciousTLDs.includes(tld)) {
        analysis.indicators.push({
            name: 'Suspicious Top-Level Domain (TLD)',
            severity: 'medium',
            weight: 14,
            description: `TLD: .${tld} (high abuse rate)`,
            owasp: 'Certain TLDs are frequently used for phishing and malware distribution due to minimal registration requirements'
        });
    }

    // Check for uncommon multi-level TLDs
    if (tld.length === 2) {
        const secondLevelTLD = parts.slice(-2).join('.');
        const suspiciousCountries = ['tk', 'ml', 'ga', 'cf'];
        if (suspiciousCountries.includes(secondLevelTLD)) {
            analysis.indicators.push({
                name: 'High-Risk Country Code TLD',
                severity: 'medium',
                weight: 10,
                description: `TLD: .${secondLevelTLD}`,
                owasp: 'Some country code TLDs are frequently used in phishing attacks'
            });
        }
    }
}

/**
 * Check 7: HTTPS Status
 * Proper HTTPS implementation is important but not definitive
 */
function checkHTTPSStatus(analysis) {
    const protocol = analysis.details.protocol;

    if (protocol === 'http:') {
        analysis.indicators.push({
            name: 'No HTTPS/Unencrypted Connection',
            severity: 'medium',
            weight: 11,
            description: 'URL uses HTTP instead of HTTPS',
            owasp: 'Unencrypted connections are vulnerable to man-in-the-middle attacks. Legitimate sites should use HTTPS'
        });
    }
}

/**
 * Check 8: Domain Reputation Check
 * Simulated check against known phishing domains
 */
function checkDomainReputation(analysis) {
    const hostname = analysis.parsedURL.hostname;

    // Simulated phishing domain database
    const knownPhishingDomains = [
        'secure-paypal.tk',
        'paypal-verify.ml',
        'amazon-login.ga',
        'microsoft-account.cf',
        'apple-id-verify.tk',
        'gmail-security-alert.ml',
        'bank-security.ga',
        'update-windows.tk'
    ];

    const knownPhishingPatterns = [
        /paypa1\./i,      // Letter 'l' instead of '1'
        /amaz0n\./i,      // Zero instead of 'o'
        /micr0soft\./i,   // Zero instead of 'o'
        /googl3\./i,      // 3 instead of 'e'
    ];

    if (knownPhishingDomains.includes(hostname.toLowerCase())) {
        analysis.indicators.push({
            name: 'Known Phishing Domain',
            severity: 'high',
            weight: 30,
            description: `Domain matches known phishing database`,
            owasp: 'This domain is known to be used in phishing campaigns. Never enter credentials or sensitive information'
        });
    }

    if (knownPhishingPatterns.some(pattern => pattern.test(hostname))) {
        analysis.indicators.push({
            name: 'Homograph Attack Pattern',
            severity: 'high',
            weight: 20,
            description: 'Domain uses character substitution to mimic legitimate brand',
            owasp: 'Homograph attacks use visually similar characters to deceive users into visiting malicious sites'
        });
    }
}

/**
 * Check 9: Homoglyph Attack Detection
 * Detects visually similar character replacements
 */
function checkHomoglyphAttacks(analysis) {
    const hostname = analysis.parsedURL.hostname.toLowerCase();
    
    // Homoglyph patterns with similar looking characters
    const homoglyphPatterns = [
        { pattern: /[0O][0O]/, char: '0/O', weight: 25 },
        { pattern: /[1l|][1l|]/, char: '1/l/|', weight: 20 },
        { pattern: /[5S]/, char: '5/S', weight: 15 },
        { pattern: /[8B]/, char: '8/B', weight: 15 },
        { pattern: /rn(?!et)/, char: 'rn/m', weight: 18 }
    ];
    
    for (let hg of homoglyphPatterns) {
        if (hg.pattern.test(hostname)) {
            analysis.indicators.push({
                name: 'Homoglyph Character Attack',
                severity: 'high',
                weight: hg.weight,
                description: `Domain uses potentially confusing character combinations (${hg.char})`,
                owasp: 'Homoglyphs use visually identical or very similar characters to impersonate legitimate domains'
            });
            break;
        }
    }
}

/**
 * Check 10: Brand Impersonation Detection
 * Detects common brand spoofing patterns
 */
function checkBrandImpersonation(analysis) {
    const hostname = analysis.parsedURL.hostname.toLowerCase();
    const fullURL = analysis.details.fullURL.toLowerCase();
    
    // Popular brands that are frequently impersonated
    const brandPatterns = [
        { brand: 'PayPal', patterns: [/pay.?pal/, /paypa[l1]/, /paypa\./, /pay-pal/] },
        { brand: 'Amazon', patterns: [/amaz[o0]n/, /amazon\./, /amaz-on/, /amaon/] },
        { brand: 'Apple', patterns: [/app[l1]e/, /apple\./, /appl-e/, /apple-security/] },
        { brand: 'Microsoft', patterns: [/micr[o0]soft/, /microsoft\./, /micro-soft/] },
        { brand: 'Google', patterns: [/g[o0]+gle/, /google\./, /goog-le/, /googl[e3]/] },
        { brand: 'Facebook', patterns: [/face?book/, /facebok/, /fb-account/] },
        { brand: 'Bank', patterns: [/banking/, /secure-bank/, /bank-login/, /bankaccess/] }
    ];
    
    for (let brand of brandPatterns) {
        const isFound = brand.patterns.some(p => p.test(hostname));
        if (isFound && !isLegitimate(hostname, brand.brand)) {
            analysis.indicators.push({
                name: `${brand.brand} Brand Impersonation`,
                severity: 'high',
                weight: 28,
                description: `Domain mimics ${brand.brand} without being official`,
                owasp: `Phishers frequently impersonate ${brand.brand} to steal credentials. Verify the URL carefully`
            });
            break;
        }
    }
}

/**
 * Check legitimate domain ownership
 */
function isLegitimate(hostname, brand) {
    const legitimate = {
        'PayPal': ['paypal.com'],
        'Amazon': ['amazon.com', 'amazon.co.uk', 'amazon.co.jp'],
        'Apple': ['apple.com'],
        'Microsoft': ['microsoft.com', 'live.com', 'outlook.com'],
        'Google': ['google.com', 'gmail.com', 'accounts.google.com'],
        'Facebook': ['facebook.com', 'fb.com'],
        'Bank': []
    };
    
    return legitimate[brand]?.some(domain => hostname.endsWith(domain)) || false;
}

/**
 * Check 11: Suspicious Keywords Detection
 * Detects common phishing keywords and phrases
 */
function checkSuspiciousKeywords(analysis) {
    const fullURL = analysis.details.fullURL.toLowerCase();
    const hostname = analysis.parsedURL.hostname.toLowerCase();
    
    const suspiciousKeywords = [
        { word: 'verify', weight: 12 },
        { word: 'confirm', weight: 12 },
        { word: 'update', weight: 14 },
        { word: 'secure', weight: 10 },
        { word: 'signin', weight: 13 },
        { word: 'login', weight: 13 },
        { word: 'account', weight: 11 },
        { word: 'password', weight: 16 },
        { word: 'urgent', weight: 14 },
        { word: 'action', weight: 12 },
        { word: 'click', weight: 10 },
        { word: 'suspended', weight: 15 },
        { word: 'alert', weight: 12 }
    ];
    
    const foundKeywords = [];
    for (let kw of suspiciousKeywords) {
        if (fullURL.includes(kw.word) && foundKeywords.length < 2) {
            foundKeywords.push(kw);
        }
    }
    
    if (foundKeywords.length > 0) {
        const totalWeight = foundKeywords.reduce((sum, kw) => sum + kw.weight, 0) / 2;
        analysis.indicators.push({
            name: 'Suspicious Keywords in URL',
            severity: 'medium',
            weight: Math.min(totalWeight, 15),
            description: `Found suspicious keywords: ${foundKeywords.map(k => k.word).join(', ')}`,
            owasp: 'Phishing URLs often contain action words to create urgency and pressure users to act quickly'
        });
    }
}

/**
 * Check 12: URL Encoding Evasion Techniques
 * Detects encoding used to bypass filters
 */
function checkEncodingEvasion(analysis) {
    const fullURL = analysis.details.fullURL;
    const hostname = analysis.parsedURL.hostname;
    
    // Check for hex encoding (%xx)
    if (/%[0-9A-Fa-f]{2}/.test(fullURL)) {
        analysis.indicators.push({
            name: 'URL Encoding Detected',
            severity: 'medium',
            weight: 14,
            description: 'URL contains hex-encoded characters',
            owasp: 'Attackers use URL encoding to evade filters and obscure malicious URLs'
        });
    }
    
    // Check for double encoding
    if (/%25[0-9A-Fa-f]{2}/.test(fullURL)) {
        analysis.indicators.push({
            name: 'Double URL Encoding Detected',
            severity: 'high',
            weight: 22,
            description: 'URL contains double-encoded characters (highly suspicious)',
            owasp: 'Double encoding is a sophisticated obfuscation technique used to bypass security filters'
        });
    }
    
    // Check for punycode encoding (IDN)
    if (/xn--/.test(hostname)) {
        analysis.indicators.push({
            name: 'Punycode/IDN Encoding',
            severity: 'medium',
            weight: 16,
            description: 'Domain uses punycode encoding which may hide non-ASCII characters',
            owasp: 'Punycode can be used to create visually identical domains using international characters'
        });
    }
}

/**
 * Check 13: Similarity to Popular Domains
 * Detects typosquatting and domain spoofing
 */
function checkSimilarityToPopularDomains(analysis) {
    const hostname = analysis.parsedURL.hostname.toLowerCase();
    
    // Popular legitimate domains
    const popularDomains = [
        'google.com', 'facebook.com', 'amazon.com', 'paypal.com',
        'microsoft.com', 'apple.com', 'gmail.com', 'yahoo.com',
        'ebay.com', 'twitter.com', 'linkedin.com', 'instagram.com'
    ];
    
    for (let domain of popularDomains) {
        const similarity = calculateSimilarity(hostname, domain);
        
        // If very similar (80%+) but not identical, it's suspicious
        if (similarity > 0.80 && similarity < 1.0 && !isLegitimate(hostname, domain.split('.')[0])) {
            analysis.indicators.push({
                name: 'Typosquatting/Domain Spoofing',
                severity: 'high',
                weight: 26,
                description: `Domain is highly similar to ${domain}`,
                owasp: 'Typosquatting domains mimic legitimate ones to catch users who mistype URLs'
            });
            break;
        }
    }
}

/**
 * Calculate string similarity using Levenshtein distance
 */
function calculateSimilarity(str1, str2) {
    const longer = str1.length > str2.length ? str1 : str2;
    const shorter = str1.length > str2.length ? str2 : str1;
    
    if (longer.length === 0) return 1.0;
    
    const editDistance = getEditDistance(longer, shorter);
    return (longer.length - editDistance) / longer.length;
}

/**
 * Calculate edit distance (Levenshtein)
 */
function getEditDistance(s1, s2) {
    const costs = [];
    for (let i = 0; i <= s1.length; i++) {
        let lastValue = i;
        for (let j = 0; j <= s2.length; j++) {
            if (i === 0) {
                costs[j] = j;
            } else if (j > 0) {
                let newValue = costs[j - 1];
                if (s1.charAt(i - 1) !== s2.charAt(j - 1)) {
                    newValue = Math.min(Math.min(newValue, lastValue), costs[j]) + 1;
                }
                costs[j - 1] = lastValue;
                lastValue = newValue;
            }
        }
        if (i > 0) costs[s2.length] = lastValue;
    }
    return costs[s2.length];
}

// 
// RISK SCORING SYSTEM
// 

function calculateRiskScore(analysis) {
    // Sum all indicator weights
    const totalWeight = analysis.indicators.reduce((sum, ind) => sum + ind.weight, 0);

    // Normalize to 0-100 scale with better thresholds
    // Max possible weight is capped at 200 (scaled to 100%)
    const maxPossibleWeight = 200;
    analysis.riskScore = Math.min(100, Math.round((totalWeight / maxPossibleWeight) * 100));

    // Improved verdict thresholds
    if (analysis.riskScore < 20) {
        analysis.verdict = 'Safe';
        analysis.verdictClass = 'safe';
        analysis.verdictEmoji = '✅';
        
    } else if (analysis.riskScore < 60) {
        analysis.verdict = 'Suspicious';
        analysis.verdictClass = 'warning';
        analysis.verdictEmoji = '⚠️';

    } else {
        analysis.verdict = 'Likely Phishing';
        analysis.verdictClass = 'danger';
        analysis.verdictEmoji = '🚨';
    }
}

//
// UI RENDERING FUNCTIONS
//

function showLoadingState() {
    const resultsSection = document.getElementById('resultsSection');
    const verdictBadge = document.getElementById('verdictBadge');

    resultsSection.style.display = 'block';
    verdictBadge.textContent = 'Analyzing...';
    verdictBadge.className = 'verdict-badge analyzing';
    verdictBadge.innerHTML = '<span class="verdict-icon">🔍</span><span class="verdict-text">Analyzing...</span>';

    // Clear previous results
    document.getElementById('scoreFill').style.width = '0%';
    document.getElementById('scorePercentage').textContent = '0%';
}

function displayResults(analysis) {
    // Update verdict badge
    const verdictBadge = document.getElementById('verdictBadge');
    verdictBadge.className = `verdict-badge ${analysis.verdictClass}`;
    verdictBadge.innerHTML = `<span class="verdict-icon">${analysis.verdictEmoji}</span><span class="verdict-text">${analysis.verdict}</span>`;

    // Update risk score
    const scorePercentage = document.getElementById('scorePercentage');
    const scoreFill = document.getElementById('scoreFill');
    scorePercentage.textContent = `${analysis.riskScore}%`;
    scoreFill.style.width = `${analysis.riskScore}%`;

    // Update URL display
    document.getElementById('urlBox').textContent = analysis.details.fullURL;

    // Render indicators
    renderIndicators(analysis.indicators);

    // Render details
    renderDetails(analysis.details);

    // Render OWASP explanations
    renderOWASPExplanations(analysis.indicators);

    // Store current analysis for export
    window.currentAnalysis = analysis;
}

function renderIndicators(indicators) {
    const indicatorsList = document.getElementById('indicatorsList');
    indicatorsList.innerHTML = '';

    if (indicators.length === 0) {
        indicatorsList.innerHTML = '<p style="text-align: center; color: var(--text-secondary);">No suspicious indicators detected ✅</p>';
        return;
    }

    indicators.forEach(indicator => {
        const div = document.createElement('div');
        div.className = `indicator ${indicator.severity}`;
        div.innerHTML = `
            <span class="indicator-icon">${getSeverityIcon(indicator.severity)}</span>
            <div class="indicator-content">
                <div class="indicator-title">${indicator.name}</div>
                <div class="indicator-desc">${indicator.description}</div>
            </div>
            <span class="indicator-weight">+${indicator.weight}</span>
        `;
        indicatorsList.appendChild(div);
    });
}

function renderDetails(details) {
    const detailsGrid = document.getElementById('detailsGrid');
    detailsGrid.innerHTML = '';

    const detailItems = [
        { label: 'Protocol', value: details.protocol },
        { label: 'Domain/IP', value: details.domain, monospace: true },
        { label: 'Port', value: details.port },
        { label: 'Path', value: details.path || '/', monospace: true },
        { label: 'Query String', value: details.query || 'None' },
        { label: 'URL Length', value: `${details.urlLength} chars` }
    ];

    detailItems.forEach(item => {
        const div = document.createElement('div');
        div.className = 'detail-item';
        div.innerHTML = `
            <div class="detail-label">${item.label}</div>
            <div class="detail-value ${item.monospace ? 'monospace' : ''}">${escapeHTML(item.value)}</div>
        `;
        detailsGrid.appendChild(div);
    });
}

function renderOWASPExplanations(indicators) {
    const owaspContent = document.getElementById('owaspContent');
    owaspContent.innerHTML = '';

    if (indicators.length === 0) {
        owaspContent.innerHTML = '<p>No security risks detected. This URL appears to be safe based on heuristic analysis.</p>';
        return;
    }

    indicators.forEach(indicator => {
        const div = document.createElement('div');
        div.className = 'owasp-item';
        div.innerHTML = `
            <div class="owasp-title">${indicator.name}</div>
            <div class="owasp-desc">${indicator.owasp}</div>
        `;
        owaspContent.appendChild(div);
    });
}

function getSeverityIcon(severity) {
    switch (severity) {
        case 'high': return '🔴';
        case 'medium': return '🟡';
        case 'low': return '🟢';
        default: return '⚪';
    }
}

function displayError(message) {
    alert(`Error: ${message}`);
    document.getElementById('resultsSection').style.display = 'none';
}

//
// UTILITY FUNCTIONS
//

function escapeHTML(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function resetResults() {
    document.getElementById('urlInput').value = '';
    document.getElementById('resultsSection').style.display = 'none';
    document.getElementById('urlInput').focus();
    window.currentAnalysis = null;
}

function exportResults() {
    if (!window.currentAnalysis) {
        alert('No analysis results to export');
        return;
    }

    const exportData = {
        analysis: {
            timestamp: window.currentAnalysis.timestamp,
            originalInput: window.currentAnalysis.originalInput,
            normalizedURL: window.currentAnalysis.normalizedURL,
            verdict: window.currentAnalysis.verdict,
            riskScore: window.currentAnalysis.riskScore,
            indicators: window.currentAnalysis.indicators.map(ind => ({
                name: ind.name,
                severity: ind.severity,
                weight: ind.weight,
                description: ind.description,
                owasp: ind.owasp
            })),
            urlDetails: window.currentAnalysis.details
        },
        exportedAt: new Date().toLocaleString(),
        disclaimers: [
            'This analysis is based on client-side heuristic detection only',
            'Results should be verified with official sources',
            'Never enter personal information on suspicious URLs',
            'This tool provides no guarantee of accuracy'
        ]
    };

    const jsonString = JSON.stringify(exportData, null, 2);
    const blob = new Blob([jsonString], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `phishing-analysis-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

//
// THEME MANAGEMENT
//

function toggleTheme() {
    document.body.classList.toggle('dark-mode');
    const isDarkMode = document.body.classList.contains('dark-mode');
    localStorage.setItem('phishguard-theme', isDarkMode ? 'dark' : 'light');
    updateThemeIcon();
}

function restoreThemePreference() {
    const savedTheme = localStorage.getItem('phishguard-theme');
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    if (savedTheme === 'dark' || (!savedTheme && prefersDark)) {
        document.body.classList.add('dark-mode');
    }

    updateThemeIcon();
}

function updateThemeIcon() {
    const themeToggle = document.getElementById('themeToggle');
    const isDark = document.body.classList.contains('dark-mode');
    themeToggle.innerHTML = isDark ? '☀️' : '🌙';
}

//
// SESSION MANAGEMENT
//

function storeLastAnalysis(analysis) {
    try {
        // Only store essential data to avoid localStorage limits
        const storableAnalysis = {
            originalInput: analysis.originalInput,
            verdict: analysis.verdict,
            riskScore: analysis.riskScore,
            timestamp: analysis.timestamp
        };
        localStorage.setItem('phishguard-last-analysis', JSON.stringify(storableAnalysis));
    } catch (e) {
        console.warn('Could not store analysis in localStorage', e);
    }
}

function initializeResultsState() {
    const resultsSection = document.getElementById('resultsSection');
    resultsSection.style.display = 'none';
}

//
// PERFORMANCE OPTIMIZATION
//

// Debounce function for input validation (optional feature)
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

//
// SERVICE WORKER REGISTRATION (Optional)
// Enables offline functionality
//

if ('serviceWorker' in navigator) {
    // Service worker registration would go here
    // For now, the app works entirely client-side
}
