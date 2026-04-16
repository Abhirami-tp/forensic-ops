"""
Browser Cookie Analysis Module
Analyzes exported browser cookies for tracking, persistence, and risk indicators
"""
import json
import re
from typing import Dict, List
from datetime import datetime


# Known ad/tracking cookie names
TRACKING_COOKIE_NAMES = {
    '_ga', '_gid', '_gat', '_fbp', '_fbc', 'fr', '__utma', '__utmb',
    '__utmc', '__utmz', '__utmt', '__gads', 'IDE', 'DSID', 'FLC',
    'uid', 'uuid', 'tracker', 'track', 'pixel', 'analytics',
}

# Domains known for aggressive tracking
TRACKING_DOMAINS = {
    'doubleclick.net', 'googlesyndication.com', 'googletagmanager.com',
    'facebook.com', 'fbcdn.net', 'twitter.com', 'linkedin.com',
    'quantserve.com', 'scorecardresearch.com', 'outbrain.com',
    'taboola.com', 'adnxs.com', 'rubiconproject.com', 'pubmatic.com',
    'criteo.com', 'adsrvr.org', 'bluekai.com', 'krxd.net',
}


class BrowserCookieAnalyzer:
    """Analyze exported browser cookies for forensic indicators."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.data = self._load_data()
        self.cookies: List[Dict] = self._extract_cookies()

    # ── Loaders ──────────────────────────────────────────────────────────────

    def _load_data(self) -> Dict:
        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return json.load(f)
        except Exception as e:
            return {'_load_error': str(e)}

    def _extract_cookies(self) -> List[Dict]:
        raw = self.data
        if isinstance(raw, list):
            return raw
        for key in ('cookies', 'Cookies', 'cookie_data'):
            if key in raw and isinstance(raw[key], list):
                return raw[key]
        return []

    # ── Analysis ─────────────────────────────────────────────────────────────

    def analyze_cookie_summary(self) -> Dict:
        """General cookie statistics."""
        if not self.cookies:
            return {'total_cookies': 0, 'unique_domains': 0,
                    'note': 'No cookie records found in the uploaded file.'}

        domains = set()
        for c in self.cookies:
            domain = c.get('domain', c.get('host', '')).lstrip('.')
            if domain:
                domains.add(domain.lower())

        # Persistent vs session cookies
        persistent = 0
        session_cookies = 0
        for c in self.cookies:
            exp = c.get('expires', c.get('expiry', c.get('expirationDate', 0)))
            try:
                if float(exp) > 0:
                    persistent += 1
                else:
                    session_cookies += 1
            except (TypeError, ValueError):
                session_cookies += 1

        return {
            'total_cookies': len(self.cookies),
            'unique_domains': len(domains),
            'persistent_cookies': persistent,
            'session_cookies': session_cookies,
        }

    def analyze_tracking_cookies(self) -> Dict:
        """Identify tracking and third-party advertising cookies."""
        flagged = []
        for c in self.cookies:
            name = str(c.get('name', '')).lower()
            domain = c.get('domain', c.get('host', '')).lstrip('.').lower()
            reasons = []

            if any(t in name for t in TRACKING_COOKIE_NAMES):
                reasons.append(f'Known tracking cookie name: {name}')
            if any(td in domain for td in TRACKING_DOMAINS):
                reasons.append(f'Known tracking domain: {domain}')
            if name.startswith(('_ga', '_fb', '__utma', '__utmb', 'IDE')):
                reasons.append('Analytics/ad-platform cookie prefix')

            if reasons:
                flagged.append({'name': c.get('name', ''), 'domain': domain, 'reasons': reasons})

        suspicion_score = 0.0
        if self.cookies:
            ratio = len(flagged) / len(self.cookies)
            suspicion_score = min(round(ratio, 2), 1.0)

        return {
            'tracking_cookies': flagged,
            'tracking_count': len(flagged),
            'suspicion_score': suspicion_score,
            'interpretation': self._interpret_score(suspicion_score),
        }

    def analyze_persistence_risk(self) -> Dict:
        """Flag cookies with abnormally long expiry (> 1 year)."""
        now_ts = datetime.now().timestamp()
        one_year = 365 * 24 * 3600
        long_lived = []

        for c in self.cookies:
            exp = c.get('expires', c.get('expiry', c.get('expirationDate', 0)))
            try:
                exp_f = float(exp)
            except (TypeError, ValueError):
                continue

            remaining = exp_f - now_ts
            if remaining > one_year:
                years = round(remaining / one_year, 1)
                long_lived.append({
                    'name': c.get('name', ''),
                    'domain': c.get('domain', '').lstrip('.'),
                    'expires_in_years': years,
                })

        suspicion_score = 0.0
        if self.cookies and long_lived:
            suspicion_score = min(round(len(long_lived) / len(self.cookies), 2), 1.0)

        return {
            'long_lived_cookies': long_lived,
            'long_lived_count': len(long_lived),
            'suspicion_score': suspicion_score,
            'interpretation': (
                'Some cookies have abnormally long lifetimes (>1 year)'
                if long_lived else 'No abnormal cookie persistence detected'
            ),
        }

    def _interpret_score(self, score: float) -> str:
        if score < 0.2:
            return 'Low tracking activity'
        elif score < 0.5:
            return 'Moderate tracking — common for regular browsing'
        return 'High tracking exposure — many third-party tracking cookies present'

    def run_complete_analysis(self) -> Dict:
        return {
            'cookie_summary': self.analyze_cookie_summary(),
            'tracking_analysis': self.analyze_tracking_cookies(),
            'persistence_analysis': self.analyze_persistence_risk(),
        }
