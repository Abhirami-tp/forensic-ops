"""
Browser History Analysis Module
Analyzes exported browser history data for forensic indicators.
Supports JSON and plain-text history files.
"""
import json
import re
import sqlite3
from typing import Dict, List
from urllib.parse import urlparse
from datetime import datetime


# Known suspicious domain patterns
SUSPICIOUS_DOMAINS = [
    # URL shorteners — common in phishing chains
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
    'cutt.ly', 'rb.gy', 'tiny.cc', 'shorte.st', 'adf.ly',
    # Paste / code dump sites
    'pastebin.com', 'paste.ee', 'ghostbin.co', 'privatebin.net',
    'hastebin.com', 'justpaste.it',
    # TOR / anonymization proxies
    'tor2web.org', 'onion.to', 'onion.sh', '.onion',
    # Generic suspicious TLDs & keywords
]

SUSPICIOUS_TLD = {'.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.pw',
                  '.click', '.download', '.zip', '.mov'}

SUSPICIOUS_KEYWORDS_IN_URL = [
    'malware', 'exploit', 'payload', 'c2', 'command-and-control',
    'dropper', 'rat', 'keylogger', 'ransom', 'crypt', 'botnet',
    'phish', 'credential', 'harvest',
]


class BrowserHistoryAnalyzer:
    """Analyze exported browser history records for forensic indicators."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.data = self._load_data()
        self.history: List[Dict] = self._extract_history()

    # ── Loaders ──────────────────────────────────────────────────────────────

    def _load_data(self) -> Dict:
        sqlite_history = self._parse_history_sqlite()
        if sqlite_history:
            return {
                'history': sqlite_history,
                '_source_format': 'sqlite',
            }

        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                raw_text = f.read()
        except Exception as e:
            return {'_load_error': str(e), 'history': []}

        try:
            return json.loads(raw_text)
        except Exception:
            # Fallback: parse line-oriented text files that contain URLs.
            parsed_history = self._parse_plain_text_history(raw_text)
            return {
                'history': parsed_history,
                '_source_format': 'plain_text',
            }

    def _chrome_time_to_iso(self, chrome_microseconds: int) -> str:
        """Convert Chromium timestamp (microseconds since 1601-01-01) to ISO string."""
        try:
            if not chrome_microseconds:
                return ''
            unix_seconds = chrome_microseconds / 1_000_000 - 11644473600
            if unix_seconds <= 0:
                return ''
            return datetime.fromtimestamp(unix_seconds).isoformat(timespec='seconds')
        except Exception:
            return ''

    def _parse_history_sqlite(self) -> List[Dict]:
        """
        Parse Chromium/Firefox SQLite history databases.
        Supports:
        - Chromium: urls table
        - Firefox: moz_places table
        """
        entries: List[Dict] = []
        try:
            with open(self.file_path, 'rb') as f:
                header = f.read(16)
            if not header.startswith(b'SQLite format 3'):
                return entries
        except Exception:
            return entries

        try:
            conn = sqlite3.connect(f'file:{self.file_path}?mode=ro', uri=True)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()

            # Chromium / Edge history schema
            try:
                cur.execute("""
                    SELECT url, title, visit_count, last_visit_time
                    FROM urls
                    WHERE url IS NOT NULL AND url != ''
                    ORDER BY last_visit_time DESC
                    LIMIT 50000
                """)
                rows = cur.fetchall()
                for row in rows:
                    entry = {
                        'url': row['url'],
                        'title': row['title'] or '',
                        'visit_count': int(row['visit_count'] or 1),
                    }
                    ts = self._chrome_time_to_iso(int(row['last_visit_time'] or 0))
                    if ts:
                        entry['last_visit_time'] = ts
                    entries.append(entry)
            except Exception:
                pass

            # Firefox places schema fallback
            if not entries:
                try:
                    cur.execute("""
                        SELECT url, title, visit_count, last_visit_date
                        FROM moz_places
                        WHERE url IS NOT NULL AND url != ''
                        ORDER BY last_visit_date DESC
                        LIMIT 50000
                    """)
                    rows = cur.fetchall()
                    for row in rows:
                        entry = {
                            'url': row['url'],
                            'title': row['title'] or '',
                            'visit_count': int(row['visit_count'] or 1),
                        }
                        # Firefox timestamp is microseconds since Unix epoch.
                        try:
                            f_ts = int(row['last_visit_date'] or 0)
                            if f_ts > 0:
                                entry['last_visit_time'] = datetime.fromtimestamp(
                                    f_ts / 1_000_000
                                ).isoformat(timespec='seconds')
                        except Exception:
                            pass
                        entries.append(entry)
                except Exception:
                    pass

            conn.close()
        except Exception:
            return []

        return entries

    def _extract_timestamp_from_line(self, line: str) -> str:
        """Extract ISO-like timestamp from a text line, if present."""
        match = re.search(r'\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?\b', line)
        if not match:
            return ''
        return match.group(0).replace(' ', 'T')

    def _parse_plain_text_history(self, raw_text: str) -> List[Dict]:
        """
        Parse plain text into history entries.
        Expected format: one or more URLs per line, optionally with surrounding text/timestamp.
        """
        entries: List[Dict] = []
        url_pattern = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)

        for line_number, line in enumerate(raw_text.splitlines(), start=1):
            line_clean = line.strip()
            if not line_clean:
                continue

            urls = url_pattern.findall(line_clean)
            if not urls:
                continue

            timestamp = self._extract_timestamp_from_line(line_clean)
            for url in urls:
                title = line_clean.replace(url, '').strip(' -|\t')
                entry = {
                    'url': url,
                    'title': title or f'Imported text line {line_number}',
                    'visit_count': 1,
                }
                if timestamp:
                    entry['timestamp'] = timestamp
                entries.append(entry)

        return entries

    def _extract_history(self) -> List[Dict]:
        """Support several common export schemas."""
        raw = self.data
        if isinstance(raw, list):
            return raw
        for key in ('history', 'History', 'visits', 'entries', 'items'):
            if key in raw and isinstance(raw[key], list):
                return raw[key]
        return []

    # ── Analysis helpers ──────────────────────────────────────────────────────

    def _host_matches_domain(self, host: str, domain_pattern: str) -> bool:
        """
        Match full domain or subdomain boundaries only.
        Example: "t.co" matches "t.co" and "x.t.co", but not "chatgpt.com".
        """
        dom = domain_pattern.lower().strip().lstrip('.')
        if not dom:
            return False
        return host == dom or host.endswith('.' + dom)

    def _normalize_url_for_grouping(self, url: str) -> str:
        """
        Normalize URL for grouping duplicate findings.
        Keeps scheme+host+path and drops query/fragment noise.
        """
        try:
            parsed = urlparse(url if url.startswith('http') else 'http://' + url)
            scheme = parsed.scheme or 'http'
            host = parsed.netloc.lower()
            path = parsed.path or '/'
            return f'{scheme}://{host}{path}'
        except Exception:
            return url

    def _keyword_matches(self, text: str, keyword: str) -> bool:
        """
        Boundary-aware keyword match to reduce false positives from random substrings.
        """
        kw = re.escape(keyword.lower())
        pattern = rf'(^|[^a-z0-9]){kw}([^a-z0-9]|$)'
        return re.search(pattern, text.lower()) is not None

    def _is_suspicious_domain(self, url: str) -> List[str]:
        """Return list of reasons a URL is suspicious (empty = clean)."""
        reasons = []
        try:
            parsed = urlparse(url if url.startswith('http') else 'http://' + url)
            host = parsed.netloc.lower().lstrip('www.')
            path = parsed.path or ''
            query = parsed.query or ''
        except Exception:
            return reasons

        for dom in SUSPICIOUS_DOMAINS:
            if self._host_matches_domain(host, dom):
                reasons.append(f'Matches known suspicious domain: {dom}')

        ext = '.' + host.rsplit('.', 1)[-1] if '.' in host else ''
        if ext in SUSPICIOUS_TLD:
            reasons.append(f'Suspicious TLD: {ext}')

        # Match keywords in host/path/query using boundary-aware checks.
        keyword_scan_text = f'{host} {path} {query}'
        for kw in SUSPICIOUS_KEYWORDS_IN_URL:
            if self._keyword_matches(keyword_scan_text, kw):
                reasons.append(f'Suspicious keyword in URL: "{kw}"')

        if re.search(r'(\d{1,3}\.){3}\d{1,3}', host):
            reasons.append('Direct IP address access (no hostname)')

        return reasons

    def analyze_visit_summary(self) -> Dict:
        """Top-level visit statistics."""
        if not self.history:
            return {'total_visits': 0, 'unique_urls': 0, 'unique_domains': 0,
                    'note': 'No history records found in the uploaded file.'}

        urls = [e.get('url', '') for e in self.history if e.get('url')]
        domains = set()
        for u in urls:
            try:
                domains.add(urlparse(u).netloc.lower().lstrip('www.'))
            except Exception:
                pass

        visit_counts = {}
        for e in self.history:
            url = e.get('url', '')
            if url:
                visit_counts[url] = visit_counts.get(url, 0) + int(e.get('visit_count', 1))

        top_urls = sorted(visit_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            'total_visits': sum(visit_counts.values()),
            'unique_urls': len(urls),
            'unique_domains': len(domains),
            'top_visited_urls': [{'url': u, 'visits': c} for u, c in top_urls],
        }

    def analyze_suspicious_activity(self) -> Dict:
        """Identify suspicious URLs and domains in history."""
        flagged_map: Dict[str, Dict] = {}
        suspicion_score = 0.0

        for entry in self.history:
            url = entry.get('url', '')
            reasons = self._is_suspicious_domain(url)
            if reasons:
                group_key = self._normalize_url_for_grouping(url)
                if group_key not in flagged_map:
                    flagged_map[group_key] = {
                        'url': group_key,
                        'title': entry.get('title', ''),
                        'visit_count': 0,
                        'reasons': [],
                    }

                flagged_map[group_key]['visit_count'] += int(entry.get('visit_count', 1) or 1)
                existing_reasons = set(flagged_map[group_key]['reasons'])
                for reason in reasons:
                    if reason not in existing_reasons:
                        flagged_map[group_key]['reasons'].append(reason)

        flagged = sorted(
            flagged_map.values(),
            key=lambda item: item.get('visit_count', 0),
            reverse=True
        )

        if self.history:
            ratio = len(flagged) / len(self.history)
            suspicion_score = min(round(ratio * 2, 2), 1.0)
            if any(len(f['reasons']) > 1 for f in flagged):
                suspicion_score = min(suspicion_score + 0.15, 1.0)

        indicators = []
        if flagged:
            indicators.append(f'{len(flagged)} suspicious URL(s) detected in history')
        if suspicion_score >= 0.6:
            indicators.append('High proportion of suspicious browsing activity')

        return {
            'flagged_urls': flagged,
            'flagged_count': len(flagged),
            'suspicion_score': round(suspicion_score, 2),
            'indicators': indicators,
            'interpretation': self._interpret_score(suspicion_score),
        }

    def analyze_timeline(self) -> Dict:
        """Extract temporal patterns from history."""
        timestamps = []
        for entry in self.history:
            for key in ('last_visit', 'last_visit_time', 'timestamp', 'visitTime', 'time'):
                val = entry.get(key)
                if val:
                    timestamps.append(str(val))
                    break

        off_hours_count = 0
        for ts in timestamps:
            try:
                # Try ISO format first
                dt = datetime.fromisoformat(ts.replace('Z', ''))
                if dt.hour < 6 or dt.hour >= 23:
                    off_hours_count += 1
            except Exception:
                pass

        indicators = []
        if off_hours_count > 3:
            indicators.append(f'{off_hours_count} visits occurred outside normal hours (23:00–06:00)')

        return {
            'total_timestamped': len(timestamps),
            'off_hours_visits': off_hours_count,
            'indicators': indicators,
        }

    def _interpret_score(self, score: float) -> str:
        if score < 0.3:
            return 'Low risk — browsing history appears normal'
        elif score < 0.6:
            return 'Moderate risk — some suspicious URLs detected, further review recommended'
        return 'High risk — significant suspicious browsing activity detected'

    def run_complete_analysis(self) -> Dict:
        return {
            'visit_summary': self.analyze_visit_summary(),
            'suspicious_activity': self.analyze_suspicious_activity(),
            'timeline_analysis': self.analyze_timeline(),
        }
