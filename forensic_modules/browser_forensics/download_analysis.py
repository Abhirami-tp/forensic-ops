"""
Browser Download Analysis Module
Analyzes exported browser download history for suspicious file types and origins
"""
import json
import os
import re
from typing import Dict, List
from urllib.parse import urlparse


# File extensions by risk category
HIGH_RISK_EXTENSIONS = {
    '.exe', '.dll', '.sys', '.bat', '.cmd', '.com', '.scr', '.pif',
    '.vbs', '.vbe', '.js', '.jse', '.wsh', '.wsf', '.ps1', '.ps2',
    '.psm1', '.psd1', '.msi', '.msp', '.msh', '.msh1', '.msh2',
    '.reg', '.inf', '.lnk', '.hta',
}

MEDIUM_RISK_EXTENSIONS = {
    '.zip', '.rar', '.7z', '.tar', '.gz', '.iso', '.img', '.dmg',
    '.jar', '.py', '.sh', '.rb', '.pl', '.php', '.apk', '.ipa',
}

SUSPICIOUS_REFERRERS = [
    'pastebin.com', 'bit.ly', 'tinyurl.com', 'tor2web.org',
    'anonfiles.com', 'mega.nz', 'sendspace.com', 'zippyshare.com',
    'adf.ly', 'ghostbin.co',
]


class BrowserDownloadAnalyzer:
    """Analyze exported browser download history for forensic indicators."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.data = self._load_data()
        self.downloads: List[Dict] = self._extract_downloads()

    # ── Loaders ──────────────────────────────────────────────────────────────

    def _load_data(self) -> Dict:
        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return json.load(f)
        except Exception as e:
            return {'_load_error': str(e)}

    def _extract_downloads(self) -> List[Dict]:
        raw = self.data
        if isinstance(raw, list):
            return raw
        for key in ('downloads', 'Downloads', 'download_history'):
            if key in raw and isinstance(raw[key], list):
                return raw[key]
        return []

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_extension(self, entry: Dict) -> str:
        """Try to extract file ext from filename or URL."""
        filename = entry.get('filename', entry.get('file_name',
                    entry.get('target_path', '')))
        if filename:
            _, ext = os.path.splitext(str(filename))
            if ext:
                return ext.lower()

        url = entry.get('url', '')
        if url:
            path = urlparse(url).path
            _, ext = os.path.splitext(path)
            if ext:
                return ext.lower()

        return ''

    def _suspicious_referrer(self, entry: Dict) -> str:
        referrer = entry.get('referrer', entry.get('referrer_url',
                    entry.get('page_url', ''))).lower()
        for r in SUSPICIOUS_REFERRERS:
            if r in referrer:
                return r
        return ''

    # ── Analysis ─────────────────────────────────────────────────────────────

    def analyze_download_summary(self) -> Dict:
        if not self.downloads:
            return {'total_downloads': 0,
                    'note': 'No download records found in the uploaded file.'}

        high = medium = low = 0
        for d in self.downloads:
            ext = self._get_extension(d)
            if ext in HIGH_RISK_EXTENSIONS:
                high += 1
            elif ext in MEDIUM_RISK_EXTENSIONS:
                medium += 1
            else:
                low += 1

        return {
            'total_downloads': len(self.downloads),
            'high_risk_count': high,
            'medium_risk_count': medium,
            'low_risk_count': low,
        }

    def analyze_risky_downloads(self) -> Dict:
        """Flag individual downloads by risk level and suspicious origin."""
        flagged = []
        suspicion_score = 0.0

        for entry in self.downloads:
            ext = self._get_extension(entry)
            reasons = []
            risk_level = 'low'

            if ext in HIGH_RISK_EXTENSIONS:
                reasons.append(f'High-risk file type: {ext}')
                risk_level = 'high'
            elif ext in MEDIUM_RISK_EXTENSIONS:
                reasons.append(f'Medium-risk file type: {ext}')
                risk_level = 'medium'

            bad_ref = self._suspicious_referrer(entry)
            if bad_ref:
                reasons.append(f'Downloaded from suspicious referrer: {bad_ref}')
                risk_level = 'high'

            # Direct IP download source
            url = entry.get('url', '')
            host = urlparse(url).netloc if url else ''
            if re.match(r'(\d{1,3}\.){3}\d{1,3}', host):
                reasons.append('File served from raw IP address (no hostname)')
                risk_level = 'high'

            if reasons:
                flagged.append({
                    'filename': entry.get('filename', entry.get('target_path', 'unknown')),
                    'url': url,
                    'referrer': entry.get('referrer', ''),
                    'risk_level': risk_level,
                    'reasons': reasons,
                })

        if self.downloads:
            high_count = sum(1 for f in flagged if f['risk_level'] == 'high')
            mid_count = sum(1 for f in flagged if f['risk_level'] == 'medium')
            suspicion_score = min(
                round((high_count * 0.8 + mid_count * 0.3) / len(self.downloads), 2),
                1.0
            )

        return {
            'risky_downloads': flagged,
            'risky_count': len(flagged),
            'suspicion_score': suspicion_score,
            'interpretation': self._interpret_score(suspicion_score),
        }

    def _interpret_score(self, score: float) -> str:
        if score < 0.2:
            return 'Low risk — download history appears normal'
        elif score < 0.5:
            return 'Moderate risk — some suspicious downloads detected'
        return 'High risk — significant malicious download indicators detected'

    def run_complete_analysis(self) -> Dict:
        return {
            'download_summary': self.analyze_download_summary(),
            'risky_downloads': self.analyze_risky_downloads(),
        }
