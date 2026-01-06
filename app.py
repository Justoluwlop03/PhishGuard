"""
PhishGuard - Advanced Phishing URL Detection Engine
Python Flask Backend with client-side HTML/CSS frontend
"""

from flask import Flask, request, jsonify
from urllib.parse import urlparse
from datetime import datetime
import json
import re

app = Flask(__name__, static_folder='.', template_folder='.')

# ============================================
# INITIALIZATION
# ============================================

@app.route('/')
def index():
    # Serve the existing index.html from the project root
    return app.send_static_file('index.html')

@app.route('/api/analyze', methods=['POST'])
def analyze_url():
    """Main API endpoint for URL analysis"""
    try:
        data = request.get_json()
        user_input = data.get('url', '').strip()
        
        if not user_input:
            return jsonify({'error': 'Please provide a URL'}), 400
        
        # Perform analysis
        result = analyze_url_internal(user_input)
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 400


# ============================================
# CORE ANALYSIS LOGIC
# ============================================

def analyze_url_internal(user_input):
    """Main analysis function"""
    # Normalize and parse URL
    normalized_input = normalize_url(user_input)
    
    try:
        url_obj = urlparse(normalized_input)
    except Exception as e:
        raise ValueError(f"Malformed URL: {str(e)}")
    
    # Initialize analysis data
    analysis = {
        'originalInput': user_input,
        'normalizedURL': normalized_input,
        'indicators': [],
        'riskScore': 0,
        'details': extract_url_details(url_obj),
        'timestamp': datetime.now().isoformat()
    }
    
    # Run all detection checks in priority order
    check_ip_address(analysis)                      # High priority
    check_special_characters(analysis)              # High priority
    check_domain_reputation(analysis)               # High priority
    check_homoglyph_attacks(analysis)               # High priority
    check_brand_impersonation(analysis)             # High priority
    check_url_length(analysis)
    check_subdomains(analysis)
    check_url_shorteners(analysis)
    check_suspicious_tlds(analysis)
    check_https_status(analysis)
    check_suspicious_keywords(analysis)
    check_encoding_evasion(analysis)
    check_similarity_to_popular_domains(analysis)
    
    # Calculate final risk score
    calculate_risk_score(analysis)
    
    return analysis


# ============================================
# URL NORMALIZATION & PARSING
# ============================================

def normalize_url(input_url):
    """Add protocol if missing"""
    url = input_url.strip()
    if not re.match(r'^https?://', url, re.IGNORECASE):
        url = 'http://' + url
    return url


def extract_url_details(url_obj):
    """Extract URL components"""
    details = {
        'protocol': url_obj.scheme + '://',
        'domain': url_obj.hostname or '',
        'port': str(url_obj.port) if url_obj.port else 'default',
        'path': url_obj.path or '/',
        'query': url_obj.query or '',
        'fullURL': url_obj.geturl(),
        'urlLength': len(url_obj.geturl())
    }
    return details


# ============================================
# DETECTION CHECKS
# ============================================

def check_url_length(analysis):
    """Check 1: URL Length Analysis"""
    url_length = analysis['details']['urlLength']
    SAFE_LENGTH = 75
    WARNING_LENGTH = 100
    
    if url_length > WARNING_LENGTH:
        analysis['indicators'].append({
            'name': 'Excessive URL Length',
            'severity': 'high',
            'weight': 15,
            'description': f'URL is {url_length} characters (typical safe length: <{SAFE_LENGTH})',
            'owasp': 'Obfuscated URLs are commonly used to disguise malicious destinations and bypass security filters'
        })
    elif url_length > SAFE_LENGTH:
        analysis['indicators'].append({
            'name': 'Long URL Length',
            'severity': 'medium',
            'weight': 8,
            'description': f'URL is {url_length} characters (caution threshold: {SAFE_LENGTH})',
            'owasp': 'Longer URLs may contain hidden parameters or encoding used in phishing attacks'
        })


def check_ip_address(analysis):
    """Check 2: IP Address Detection"""
    hostname = analysis['details']['domain']
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    
    if re.match(ip_pattern, hostname):
        analysis['indicators'].append({
            'name': 'IP Address Instead of Domain',
            'severity': 'high',
            'weight': 25,
            'description': f'Direct IP address detected: {hostname}',
            'owasp': 'Legitimate sites use registered domain names. Direct IP addresses bypass domain verification and are commonly used in phishing and malware delivery'
        })


def check_subdomains(analysis):
    """Check 3: Subdomain Analysis"""
    hostname = analysis['details']['domain']
    subdomain_count = hostname.count('.') - 1
    
    if subdomain_count >= 5:
        analysis['indicators'].append({
            'name': 'Excessive Subdomains',
            'severity': 'high',
            'weight': 20,
            'description': f'{subdomain_count} subdomains detected (typical: 1-2)',
            'owasp': 'Attackers use multiple subdomains to confuse users about the actual domain being accessed'
        })
    elif subdomain_count >= 3:
        analysis['indicators'].append({
            'name': 'Multiple Subdomains',
            'severity': 'medium',
            'weight': 10,
            'description': f'{subdomain_count} subdomains detected (caution level: 3+)',
            'owasp': 'Complex subdomain structures may be used to obscure the true origin of content'
        })


def check_url_shorteners(analysis):
    """Check 4: URL Shortener Detection"""
    hostname = analysis['details']['domain'].lower()
    
    shortener_patterns = [
        r'bit\.ly',
        r'tinyurl',
        r'goo\.gl',
        r'short\.link',
        r'ow\.ly',
        r'buff\.ly',
        r'adf\.ly',
        r'tiny\.cc',
        r'url\.shortener',
        r'tr\.im',
        r'is\.gd',
        r'mcaf\.ee'
    ]
    
    is_shortener = any(re.search(pattern, hostname) for pattern in shortener_patterns)
    
    if is_shortener:
        analysis['indicators'].append({
            'name': 'URL Shortener Detected',
            'severity': 'high',
            'weight': 22,
            'description': f'Shortened URL detected: {hostname}',
            'owasp': 'URL shorteners hide the actual destination. Phishers use them to conceal malicious links and bypass email filters'
        })


def check_special_characters(analysis):
    """Check 5: Special Characters Analysis"""
    full_url = analysis['details']['fullURL']
    hostname = analysis['details']['domain']
    
    # Check for @ symbol
    if '@' in full_url:
        analysis['indicators'].append({
            'name': 'URL Spoofing Character (@)',
            'severity': 'high',
            'weight': 25,
            'description': 'URL contains @ character which can obscure actual destination',
            'owasp': 'The @ character in URLs causes browsers to interpret the portion before it as credentials, obscuring the actual domain'
        })
    
    # Check for excessive hyphens
    domain_hyphens = hostname.count('-')
    if domain_hyphens >= 3:
        analysis['indicators'].append({
            'name': 'Excessive Hyphens in Domain',
            'severity': 'medium',
            'weight': 12,
            'description': f'Domain contains {domain_hyphens} hyphens (suspicious: 3+)',
            'owasp': 'Multiple hyphens are often used in typosquatting attacks to create domains similar to legitimate ones'
        })
    
    # Check for multiple dots
    dots = full_url.count('.')
    if dots > 8:
        analysis['indicators'].append({
            'name': 'Excessive Dots in URL',
            'severity': 'medium',
            'weight': 8,
            'description': f'URL contains {dots} dots (typical: 2-4)',
            'owasp': 'Excessive dots can be used to confuse users about the actual domain structure'
        })


def check_suspicious_tlds(analysis):
    """Check 6: Suspicious TLD Detection"""
    hostname = analysis['details']['domain']
    parts = hostname.split('.')
    tld = parts[-1].lower() if parts else ''
    
    suspicious_tlds = [
        'tk', 'ml', 'ga', 'cf',      # Free TLDs
        'pw', 'top', 'download',     # High risk
        'date', 'review', 'stream',  # Commonly abused
        'zip', 'loan', 'men'         # Phishing-prone
    ]
    
    if tld in suspicious_tlds:
        analysis['indicators'].append({
            'name': 'Suspicious Top-Level Domain (TLD)',
            'severity': 'medium',
            'weight': 14,
            'description': f'TLD: .{tld} (high abuse rate)',
            'owasp': 'Certain TLDs are frequently used for phishing and malware distribution due to minimal registration requirements'
        })


def check_https_status(analysis):
    """Check 7: HTTPS Status"""
    protocol = analysis['details']['protocol']
    
    if not protocol.startswith('https'):
        analysis['indicators'].append({
            'name': 'No HTTPS/Unencrypted Connection',
            'severity': 'medium',
            'weight': 11,
            'description': 'URL uses HTTP instead of HTTPS',
            'owasp': 'Unencrypted connections are vulnerable to man-in-the-middle attacks. Legitimate sites should use HTTPS'
        })


def check_domain_reputation(analysis):
    """Check 8: Domain Reputation Check"""
    hostname = analysis['details']['domain'].lower()
    
    # Known phishing domains
    known_phishing = [
        'secure-paypal.tk',
        'paypal-verify.ml',
        'amazon-login.ga',
        'microsoft-account.cf',
        'apple-id-verify.tk',
        'gmail-security-alert.ml',
        'bank-security.ga',
        'update-windows.tk'
    ]
    
    # Known phishing patterns
    phishing_patterns = [
        r'paypa1\.',      # letter 'l' instead of '1'
        r'amaz0n\.',      # zero instead of 'o'
        r'micr0soft\.',   # zero instead of 'o'
        r'googl3\.',      # 3 instead of 'e'
    ]
    
    if hostname in known_phishing:
        analysis['indicators'].append({
            'name': 'Known Phishing Domain',
            'severity': 'high',
            'weight': 30,
            'description': 'Domain matches known phishing database',
            'owasp': 'This domain is known to be used in phishing campaigns. Never enter credentials or sensitive information'
        })
    
    if any(re.search(pattern, hostname, re.IGNORECASE) for pattern in phishing_patterns):
        analysis['indicators'].append({
            'name': 'Homograph Attack Pattern',
            'severity': 'high',
            'weight': 20,
            'description': 'Domain uses character substitution to mimic legitimate brand',
            'owasp': 'Homograph attacks use visually similar characters to deceive users into visiting malicious sites'
        })


def check_homoglyph_attacks(analysis):
    """Check 9: Homoglyph Attack Detection"""
    hostname = analysis['details']['domain'].lower()
    
    # Homoglyph patterns
    homoglyph_patterns = [
        {'pattern': r'[0O]{2,}', 'char': '0/O', 'weight': 25},
        {'pattern': r'[1l|]{2,}', 'char': '1/l/|', 'weight': 20},
        {'pattern': r'[5S]{2,}', 'char': '5/S', 'weight': 15},
        {'pattern': r'[8B]{2,}', 'char': '8/B', 'weight': 15},
        {'pattern': r'rn(?!et)', 'char': 'rn/m', 'weight': 18}
    ]
    
    for hg in homoglyph_patterns:
        if re.search(hg['pattern'], hostname, re.IGNORECASE):
            analysis['indicators'].append({
                'name': 'Homoglyph Character Attack',
                'severity': 'high',
                'weight': hg['weight'],
                'description': f"Domain uses potentially confusing character combinations ({hg['char']})",
                'owasp': 'Homoglyphs use visually identical or very similar characters to impersonate legitimate domains'
            })
            break


def check_brand_impersonation(analysis):
    """Check 10: Brand Impersonation Detection"""
    hostname = analysis['details']['domain'].lower()
    full_url = analysis['details']['fullURL'].lower()
    
    # Popular brands and their patterns
    brand_patterns = {
        'PayPal': [r'pay.?pal', r'paypa[l1]', r'paypa\.', r'pay-pal'],
        'Amazon': [r'amaz[o0]n', r'amazon\.', r'amaz-on', r'amaon'],
        'Apple': [r'app[l1]e', r'apple\.', r'appl-e', r'apple-security'],
        'Microsoft': [r'micr[o0]soft', r'microsoft\.', r'micro-soft'],
        'Google': [r'g[o0]+gle', r'google\.', r'goog-le', r'googl[e3]'],
        'Facebook': [r'face?book', r'facebok', r'fb-account'],
        'Bank': [r'banking', r'secure-bank', r'bank-login', r'bankaccess']
    }
    
    legitimate_domains = {
        'PayPal': ['paypal.com'],
        'Amazon': ['amazon.com', 'amazon.co.uk', 'amazon.co.jp'],
        'Apple': ['apple.com'],
        'Microsoft': ['microsoft.com', 'live.com', 'outlook.com'],
        'Google': ['google.com', 'gmail.com', 'accounts.google.com'],
        'Facebook': ['facebook.com', 'fb.com']
    }
    
    for brand, patterns in brand_patterns.items():
        for pattern in patterns:
            if re.search(pattern, hostname, re.IGNORECASE):
                is_legit = any(hostname.endswith(d) for d in legitimate_domains.get(brand, []))
                if not is_legit:
                    analysis['indicators'].append({
                        'name': f'{brand} Brand Impersonation',
                        'severity': 'high',
                        'weight': 28,
                        'description': f'Domain mimics {brand} without being official',
                        'owasp': f'Phishers frequently impersonate {brand} to steal credentials. Verify the URL carefully'
                    })
                break


def check_suspicious_keywords(analysis):
    """Check 11: Suspicious Keywords Detection"""
    full_url = analysis['details']['fullURL'].lower()
    
    suspicious_keywords = {
        'verify': 12, 'confirm': 12, 'update': 14, 'secure': 10,
        'signin': 13, 'login': 13, 'account': 11, 'password': 16,
        'urgent': 14, 'action': 12, 'click': 10, 'suspended': 15,
        'alert': 12
    }
    
    found_keywords = []
    for keyword, weight in suspicious_keywords.items():
        if keyword in full_url and len(found_keywords) < 2:
            found_keywords.append((keyword, weight))
    
    if found_keywords:
        total_weight = sum(w for _, w in found_keywords) // 2
        analysis['indicators'].append({
            'name': 'Suspicious Keywords in URL',
            'severity': 'medium',
            'weight': min(total_weight, 15),
            'description': f"Found suspicious keywords: {', '.join(k for k, _ in found_keywords)}",
            'owasp': 'Phishing URLs often contain action words to create urgency and pressure users to act quickly'
        })


def check_encoding_evasion(analysis):
    """Check 12: URL Encoding Evasion Techniques"""
    full_url = analysis['details']['fullURL']
    hostname = analysis['details']['domain']
    
    # Check for hex encoding
    if re.search(r'%[0-9A-Fa-f]{2}', full_url):
        analysis['indicators'].append({
            'name': 'URL Encoding Detected',
            'severity': 'medium',
            'weight': 14,
            'description': 'URL contains hex-encoded characters',
            'owasp': 'Attackers use URL encoding to evade filters and obscure malicious URLs'
        })
    
    # Check for double encoding
    if re.search(r'%25[0-9A-Fa-f]{2}', full_url):
        analysis['indicators'].append({
            'name': 'Double URL Encoding Detected',
            'severity': 'high',
            'weight': 22,
            'description': 'URL contains double-encoded characters (highly suspicious)',
            'owasp': 'Double encoding is a sophisticated obfuscation technique used to bypass security filters'
        })
    
    # Check for punycode
    if re.search(r'xn--', hostname):
        analysis['indicators'].append({
            'name': 'Punycode/IDN Encoding',
            'severity': 'medium',
            'weight': 16,
            'description': 'Domain uses punycode encoding which may hide non-ASCII characters',
            'owasp': 'Punycode can be used to create visually identical domains using international characters'
        })


def check_similarity_to_popular_domains(analysis):
    """Check 13: Similarity to Popular Domains - Typosquatting Detection"""
    hostname = analysis['details']['domain'].lower()
    
    popular_domains = [
        'google.com', 'facebook.com', 'amazon.com', 'paypal.com',
        'microsoft.com', 'apple.com', 'gmail.com', 'yahoo.com',
        'ebay.com', 'twitter.com', 'linkedin.com', 'instagram.com'
    ]
    
    for domain in popular_domains:
        similarity = calculate_similarity(hostname, domain)
        
        # If very similar but not identical, it's suspicious
        if 0.80 < similarity < 1.0:
            is_legit = hostname.endswith(domain)
            if not is_legit:
                analysis['indicators'].append({
                    'name': 'Typosquatting/Domain Spoofing',
                    'severity': 'high',
                    'weight': 26,
                    'description': f'Domain is highly similar to {domain}',
                    'owasp': 'Typosquatting domains mimic legitimate ones to catch users who mistype URLs'
                })
                break


def calculate_similarity(str1, str2):
    """Calculate string similarity using Levenshtein distance"""
    longer = str1 if len(str1) > len(str2) else str2
    shorter = str2 if len(str1) > len(str2) else str1
    
    if len(longer) == 0:
        return 1.0
    
    edit_distance = get_edit_distance(longer, shorter)
    return (len(longer) - edit_distance) / len(longer)


def get_edit_distance(s1, s2):
    """Calculate edit distance using Levenshtein algorithm"""
    if len(s1) < len(s2):
        return get_edit_distance(s2, s1)
    
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    
    return previous_row[-1]


# ============================================
# RISK SCORING SYSTEM
# ============================================

def calculate_risk_score(analysis):
    """Calculate risk score and determine verdict"""
    # Sum all indicator weights
    total_weight = sum(ind['weight'] for ind in analysis['indicators'])
    
    # Normalize to 0-100 scale with improved thresholds
    max_possible_weight = 200
    risk_score = min(100, round((total_weight / max_possible_weight) * 100))
    
    analysis['riskScore'] = risk_score
    
    # Improved verdict thresholds
    if risk_score < 20:
        analysis['verdict'] = 'Safe'
        analysis['verdictClass'] = 'safe'
        analysis['verdictEmoji'] = '✅'
    elif risk_score < 60:
        analysis['verdict'] = 'Suspicious'
        analysis['verdictClass'] = 'warning'
        analysis['verdictEmoji'] = '⚠️'
    else:
        analysis['verdict'] = 'Likely Phishing'
        analysis['verdictClass'] = 'danger'
        analysis['verdictEmoji'] = '🚨'


# ============================================
# ERROR HANDLERS
# ============================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def server_error(error):
    return jsonify({'error': 'Server error'}), 500


# ============================================
# RUN APPLICATION
# ============================================

if __name__ == '__main__':
    print("=" * 60)
    print("PhishGuard - Advanced Phishing URL Detector")
    print("=" * 60)
    print("\n🚀 Starting Flask server...")
    print("📍 Open your browser and navigate to: http://localhost:5000")
    print("🔐 Analyzing URLs in real-time with Python backend\n")
    print("Press CTRL+C to stop the server\n")
    
    app.run(debug=True, host='localhost', port=5000)
