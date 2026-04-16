"""
Phishing Detection Module
Analyzes emails for phishing indicators using heuristic scoring.
"""
import email
from email import policy
from email.parser import BytesParser
import re
from typing import Dict, List
from urllib.parse import urlparse, unquote
import html


class PhishingDetector:
    """Detect phishing attempts in emails using multi-layer heuristics."""

    # Expanded URL shortener list
    URL_SHORTENERS = {
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
        'buff.ly', 'adf.ly', 'shorte.st', 'clck.ru', 'short.link',
        'rebrand.ly', 'cutt.ly', 'tiny.cc', 'rb.gy',
    }

    # Expanded suspicious TLD list (free/abuse-prone registries)
    SUSPICIOUS_TLDS = {
        '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.pw',
        '.cc', '.ws', '.info', '.biz', '.click', '.link', '.live',
        '.online', '.site', '.website', '.tech', '.icu',
    }

    # High-value brand keywords that phishing domains impersonate
    BRAND_KEYWORDS = [
        'paypal', 'amazon', 'apple', 'google', 'microsoft', 'netflix',
        'facebook', 'instagram', 'twitter', 'linkedin', 'dropbox',
        'bankofamerica', 'wellsfargo', 'chase', 'citibank', 'hsbc',
        'dhl', 'fedex', 'ups', 'usps',
    ]

    # Content urgency/threat/sensitive keyword groups
    URGENCY_KEYWORDS = [
        'urgent', 'immediate', 'action required', 'verify now', 'suspend',
        'limited time', 'expires', 'act now', 'last chance', 'final notice',
        'deadline', 'respond immediately',
    ]

    THREAT_KEYWORDS = [
        'suspended', 'locked', 'compromised', 'unauthorized',
        'unusual activity', 'security alert', 'your account has been',
        'we detected', 'suspicious login', 'breach',
    ]

    SENSITIVE_KEYWORDS = [
        'password', 'social security', 'credit card', 'bank account',
        'pin', 'ssn', 'date of birth', 'mother\'s maiden', 'security question',
        'cvv', 'routing number',
    ]

    # Common generic phishing greetings
    GENERIC_GREETINGS = [
        'dear customer', 'dear user', 'dear member', 'valued customer',
        'dear account holder', 'dear client', 'hello user',
    ]

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.message = self._parse_email()

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------
    def _parse_email(self):
        """Parse email with robust encoding fallback."""
        try:
            with open(self.file_path, 'rb') as f:
                return BytesParser(policy=policy.default).parse(f)
        except Exception:
            pass
        for encoding in ('utf-8', 'latin-1', 'windows-1252'):
            try:
                with open(self.file_path, 'r', encoding=encoding, errors='replace') as f:
                    return email.message_from_file(f)
            except Exception:
                continue
        raise ValueError(f"Unable to parse email file: {self.file_path}")

    # ------------------------------------------------------------------
    # URL extraction
    # ------------------------------------------------------------------
    def _get_body_parts(self) -> Dict[str, str]:
        """Return {'plain': ..., 'html': ...} body text."""
        plain, html_body = '', ''
        if self.message.is_multipart():
            for part in self.message.walk():
                ct = part.get_content_type()
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                text = self._decode_payload(payload)
                if ct == 'text/plain':
                    plain += text
                elif ct == 'text/html':
                    html_body += text
        else:
            payload = self.message.get_payload(decode=True)
            if payload:
                plain = self._decode_payload(payload)
        return {'plain': plain, 'html': html_body}

    def _decode_payload(self, payload: bytes) -> str:
        """Decode bytes payload with multi-encoding fallback."""
        for enc in ('utf-8', 'latin-1', 'windows-1252'):
            try:
                return payload.decode(enc)
            except (UnicodeDecodeError, AttributeError):
                continue
        return payload.decode('utf-8', errors='replace')

    def _find_urls(self, text: str) -> List[str]:
        """Find URLs in plain text using a robust regex (RFC 3986 aware)."""
        # Fixed: proper escaping for parentheses in character class
        url_pattern = re.compile(
            r'https?://[^\s\'"<>\[\]{}|\\^`]+'
        )
        return url_pattern.findall(text)

    def _find_urls_html(self, html_text: str) -> List[str]:
        """Extract URLs from HTML href/src attributes and inline text."""
        href_pattern = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
        src_pattern  = re.compile(r'src=["\']([^"\']+)["\']', re.IGNORECASE)
        urls = href_pattern.findall(html_text) + src_pattern.findall(html_text)
        # Decode HTML entities and also scan plain URLs in the HTML source
        decoded = html.unescape(html_text)
        urls.extend(self._find_urls(decoded))
        return urls

    def extract_urls(self) -> List[str]:
        """Extract and deduplicate all URLs from the email."""
        parts = self._get_body_parts()
        urls = self._find_urls(parts['plain'])
        if parts['html']:
            urls.extend(self._find_urls_html(parts['html']))
        # Decode percent-encoding and deduplicate
        decoded = [unquote(u) for u in urls]
        return list(set(decoded))

    # ------------------------------------------------------------------
    # URL analysis
    # ------------------------------------------------------------------
    def analyze_urls(self) -> Dict:
        """Analyze extracted URLs for phishing indicators."""
        urls = self.extract_urls()
        suspicious_urls = []
        max_risk = 0.0

        for url in urls:
            url_risk = 0.0
            url_indicators: List[str] = []

            try:
                parsed = urlparse(url)
                domain = parsed.netloc.lower()
                path   = parsed.path.lower()
                query  = parsed.query.lower()

                # 1. IP address instead of hostname
                if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
                    url_risk += 0.4
                    url_indicators.append("Uses raw IP address instead of domain name")

                # 2. URL shortener
                base_domain = self._get_base_domain(domain)
                if base_domain in self.URL_SHORTENERS:
                    url_risk += 0.25
                    url_indicators.append(f"URL shortener detected: {base_domain}")

                # 3. Suspicious TLD
                if any(domain.endswith(tld) for tld in self.SUSPICIOUS_TLDS):
                    url_risk += 0.2
                    url_indicators.append(f"Suspicious TLD in domain: {domain}")

                # 4. Excessive subdomains (> 3 dots)
                dot_count = domain.count('.')
                if dot_count > 3:
                    url_risk += 0.2
                    url_indicators.append(f"Excessive subdomains ({dot_count} dots)")

                # 5. URL obfuscation: @ or encoded characters
                if '@' in url:
                    url_risk += 0.4
                    url_indicators.append("@ symbol in URL — credentials/redirect obfuscation")

                # 6. Brand keyword in non-brand domain
                for brand in self.BRAND_KEYWORDS:
                    if brand in domain and not domain.endswith(f'.{brand}.com'):
                        url_risk += 0.3
                        url_indicators.append(f"Brand name '{brand}' used in non-official domain")
                        break

                # 7. Suspicious action keywords in path/query
                action_keywords = ['login', 'signin', 'verify', 'account', 'secure',
                                   'update', 'confirm', 'validate', 'banking', 'password']
                if any(kw in path or kw in query for kw in action_keywords):
                    url_risk += 0.15
                    url_indicators.append("Suspicious action keyword in URL path/query")

                # 8. IDN / Punycode homoglyph attack
                if 'xn--' in domain:
                    url_risk += 0.3
                    url_indicators.append("Punycode/IDN domain — possible homoglyph attack")

                if url_risk > 0:
                    suspicious_urls.append({
                        'url': url,
                        'domain': domain,
                        'risk_score': round(min(url_risk, 1.0), 2),
                        'indicators': url_indicators,
                    })
                    max_risk = max(max_risk, url_risk)

            except Exception as e:
                suspicious_urls.append({'url': url, 'error': str(e)})

        return {
            'total_urls': len(urls),
            'suspicious_urls': suspicious_urls,
            'risk_score': round(min(max_risk, 1.0), 2),
            'all_urls': urls,
            'interpretation': self._interpret_url_analysis(max_risk),
        }

    # ------------------------------------------------------------------
    # Content analysis
    # ------------------------------------------------------------------
    def analyze_content(self) -> Dict:
        """Analyze email body for phishing content patterns."""
        body = self._get_body_parts()['plain']

        risk_score = 0.0
        indicators: List[str] = []

        # Urgency language
        urgency_count = sum(body.lower().count(kw) for kw in self.URGENCY_KEYWORDS)
        if urgency_count >= 3:
            risk_score += 0.3
            indicators.append(f"High urgency language ({urgency_count} instances)")
        elif urgency_count >= 1:
            risk_score += 0.15
            indicators.append(f"Urgency language detected ({urgency_count} instance(s))")

        # Threat language
        threat_count = sum(body.lower().count(kw) for kw in self.THREAT_KEYWORDS)
        if threat_count >= 2:
            risk_score += 0.3
            indicators.append(f"Threat language detected ({threat_count} instances)")
        elif threat_count == 1:
            risk_score += 0.15
            indicators.append("Mild threat language detected")

        # Sensitive information requests
        sensitive_count = sum(body.lower().count(kw) for kw in self.SENSITIVE_KEYWORDS)
        if sensitive_count > 0:
            risk_score += min(0.4, sensitive_count * 0.1)
            indicators.append(f"Requests for sensitive information ({sensitive_count} keyword(s))")

        # Generic greeting
        if any(g in body.lower() for g in self.GENERIC_GREETINGS):
            risk_score += 0.2
            indicators.append("Generic impersonal greeting detected")

        # Excessive spacing / double punctuation (basic grammar heuristic)
        formatting_issues = body.count('  ') + body.count(',,') + body.count('..')
        if formatting_issues > 5:
            risk_score += 0.1
            indicators.append("Multiple formatting/grammar anomalies detected")

        # HTML-only email with no plain text (common in phishing)
        parts = self._get_body_parts()
        if not parts['plain'] and parts['html']:
            risk_score += 0.1
            indicators.append("Email has HTML body only — no plain-text alternative")

        return {
            'urgency_indicators': urgency_count,
            'threat_indicators': threat_count,
            'sensitive_info_requests': sensitive_count,
            'risk_score': round(min(risk_score, 1.0), 2),
            'indicators': indicators,
            'interpretation': self._interpret_content_analysis(risk_score),
        }

    # ------------------------------------------------------------------
    # Domain mismatch
    # ------------------------------------------------------------------
    def check_sender_domain_mismatch(self) -> Dict:
        """Check if embedded link domains differ from the sender domain."""
        from_header = self.message.get('From', '')
        from_email  = self._extract_email(from_header)
        from_domain = from_email.split('@')[-1].lower() if '@' in from_email else ''

        urls = self.extract_urls()
        mismatched: List[Dict] = []

        for url in urls:
            try:
                parsed    = urlparse(url)
                url_domain = parsed.netloc.lower().replace('www.', '')
                fd_clean  = from_domain.lower().replace('www.', '')

                if fd_clean and url_domain and fd_clean not in url_domain:
                    mismatched.append({
                        'url': url,
                        'url_domain': url_domain,
                        'sender_domain': from_domain,
                    })
            except Exception:
                pass

        risk_score = round(min(len(mismatched) * 0.15, 0.6), 2) if mismatched else 0.0

        return {
            'sender_domain': from_domain,
            'mismatched_domains': mismatched,
            'mismatch_count': len(mismatched),
            'risk_score': risk_score,
            'interpretation': (
                f"{len(mismatched)} link(s) point to domains different from sender's domain"
                if mismatched else "All links are consistent with sender domain"
            ),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _extract_email(self, header: str) -> str:
        if not header:
            return ''
        m = re.search(r'<(.+?)>', header)
        if m:
            return m.group(1).strip().lower()
        m = re.search(r'[\w\.\+\-]+@[\w\.\-]+\.\w+', header)
        if m:
            return m.group(0).strip().lower()
        return header.strip().lower()

    def _get_base_domain(self, domain: str) -> str:
        """Return the registrable/base domain (e.g. bit.ly from foo.bit.ly)."""
        parts = domain.split('.')
        if len(parts) >= 2:
            return '.'.join(parts[-2:])
        return domain

    def _interpret_url_analysis(self, score: float) -> str:
        if score < 0.3:
            return "URLs appear legitimate"
        elif score < 0.6:
            return "Some suspicious URL indicators — exercise caution"
        else:
            return "High-risk URLs detected — likely phishing attempt"

    def _interpret_content_analysis(self, score: float) -> str:
        if score < 0.3:
            return "Content appears normal"
        elif score < 0.6:
            return "Some phishing content indicators present"
        else:
            return "High likelihood of phishing — multiple red flags in content"

    def _interpret_overall(self, score: float) -> str:
        if score < 0.3:
            return "LOW RISK — Email appears legitimate"
        elif score < 0.6:
            return "MODERATE RISK — Verify sender before taking action"
        else:
            return "HIGH RISK — Likely phishing; do not click links or provide information"

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------
    def run_complete_analysis(self) -> Dict:
        """Run all phishing detection checks and return combined results."""
        url_analysis     = self.analyze_urls()
        content_analysis = self.analyze_content()
        domain_analysis  = self.check_sender_domain_mismatch()

        # Weighted composite score: URL 40%, Content 40%, Domain 20%
        overall_score = (
            url_analysis['risk_score']     * 0.40 +
            content_analysis['risk_score'] * 0.40 +
            domain_analysis['risk_score']  * 0.20
        )

        return {
            'url_analysis':           url_analysis,
            'content_analysis':       content_analysis,
            'domain_mismatch':        domain_analysis,
            'overall_phishing_score': round(overall_score, 2),
            'overall_interpretation': self._interpret_overall(overall_score),
        }
