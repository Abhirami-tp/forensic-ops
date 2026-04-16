"""
Email Header Analysis Module
Analyzes email headers for spoofing and tampering indicators.
Compliant with RFC 5321, RFC 5322, RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC).
"""
import email
from email import policy
from email.parser import BytesParser
import re
from typing import Dict, List, Optional
from datetime import datetime
import ipaddress


class EmailHeaderAnalyzer:
    """Analyze email headers for authenticity and spoofing indicators."""

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.message = self._parse_email()

    def _parse_email(self):
        """Parse email file with robust encoding fallback."""
        try:
            with open(self.file_path, 'rb') as f:
                return BytesParser(policy=policy.default).parse(f)
        except Exception:
            pass
        # Fallback: try multiple encodings
        for encoding in ('utf-8', 'latin-1', 'windows-1252'):
            try:
                with open(self.file_path, 'r', encoding=encoding, errors='replace') as f:
                    return email.message_from_file(f)
            except Exception:
                continue
        raise ValueError(f"Unable to parse email file: {self.file_path}")

    # ------------------------------------------------------------------
    # Basic headers
    # ------------------------------------------------------------------
    def extract_basic_headers(self) -> Dict:
        """Extract standard RFC 5322 headers."""
        return {
            'from':        self.message.get('From', 'Not found'),
            'to':          self.message.get('To', 'Not found'),
            'subject':     self.message.get('Subject', 'Not found'),
            'date':        self.message.get('Date', 'Not found'),
            'message_id':  self.message.get('Message-ID', 'Not found'),
            'return_path': self.message.get('Return-Path', 'Not found'),
            'reply_to':    self.message.get('Reply-To', 'Not found'),
            'mime_version':self.message.get('MIME-Version', 'Not found'),
            'content_type':self.message.get('Content-Type', 'Not found'),
        }

    # ------------------------------------------------------------------
    # Received-header routing analysis
    # ------------------------------------------------------------------
    def analyze_received_headers(self) -> Dict:
        """Analyze Received headers for routing path and anomalies."""
        received_headers = self.message.get_all('Received', [])

        hops = []
        ip_addresses = []

        for received in received_headers:
            ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', received)
            # Filter out obviously non-routable placeholders like 0.0.0.0
            valid_ips = [ip for ip in ips if self._is_meaningful_ip(ip)]
            ip_addresses.extend(valid_ips)
            hops.append({
                'raw': received,
                'ip_addresses': valid_ips,
            })

        suspicion_score = 0.0
        indicators = []

        if len(received_headers) == 0:
            suspicion_score += 0.5
            indicators.append("No Received headers — highly suspicious or locally injected email")
        # Only flag 1 hop as a mild note, not a strong indicator
        elif len(received_headers) == 1:
            suspicion_score += 0.1
            indicators.append("Single Received header — may indicate direct delivery or automated email")

        unique_ips = list(set(ip_addresses))

        # Flag private/loopback IPs appearing mid-chain (not first/last hop)
        for ip in unique_ips:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback:
                    suspicion_score += 0.1
                    indicators.append(f"Private/loopback IP in routing chain: {ip}")
                    break
            except ValueError:
                pass

        return {
            'total_hops': len(received_headers),
            'ip_addresses': unique_ips,
            'routing_path': hops,
            'suspicion_score': round(min(suspicion_score, 1.0), 2),
            'indicators': indicators,
        }

    # ------------------------------------------------------------------
    # Header manipulation / spoofing detection
    # ------------------------------------------------------------------
    def detect_header_manipulation(self) -> Dict:
        """Detect header manipulation and spoofing (RFC 5321/5322)."""
        indicators = []
        suspicion_score = 0.0

        from_header   = self.message.get('From', '')
        return_path   = self.message.get('Return-Path', '')
        reply_to      = self.message.get('Reply-To', '')
        sender_header = self.message.get('Sender', '')

        from_email        = self._extract_email(from_header)
        return_path_email = self._extract_email(return_path)
        reply_to_email    = self._extract_email(reply_to)
        sender_email      = self._extract_email(sender_header)

        from_domain        = self._extract_domain(from_email)
        return_path_domain = self._extract_domain(return_path_email)
        reply_to_domain    = self._extract_domain(reply_to_email)
        sender_domain      = self._extract_domain(sender_email)

        # 1. From vs Return-Path domain mismatch
        if from_domain and return_path_domain and from_domain != return_path_domain:
            suspicion_score += 0.4
            indicators.append(
                f"From domain ({from_domain}) differs from Return-Path domain ({return_path_domain})"
            )

        # 2. Reply-To redirects to different domain
        if reply_to_email and from_email and reply_to_domain != from_domain:
            suspicion_score += 0.25
            indicators.append(
                f"Reply-To domain ({reply_to_domain}) differs from From domain ({from_domain})"
            )

        # 3. Sender header differs from From (legitimate in bulk mail, but worth noting)
        if sender_email and from_email and sender_domain != from_domain:
            suspicion_score += 0.15
            indicators.append(
                f"Sender header domain ({sender_domain}) differs from From domain ({from_domain})"
            )

        # 4. Display name spoofing — email address embedded in display name
        if from_header and '<' in from_header:
            display_name = from_header.split('<')[0].strip().strip('"')
            if re.search(r'[\w\.-]+@[\w\.-]+\.\w+', display_name):
                suspicion_score += 0.3
                indicators.append("Email address embedded in display name — potential spoofing")

        # 5. Malformed Message-ID
        message_id = self.message.get('Message-ID', '')
        if message_id and not re.match(r'<.+@.+>', message_id.strip()):
            suspicion_score += 0.2
            indicators.append(f"Malformed Message-ID: {message_id}")
        elif not message_id:
            suspicion_score += 0.1
            indicators.append("Missing Message-ID header")

        # 6. Date header missing or malformed
        date_header = self.message.get('Date', '')
        if not date_header:
            suspicion_score += 0.1
            indicators.append("Missing Date header")

        # 7. Multiple From headers (RFC 5322 violation)
        all_from = self.message.get_all('From', [])
        if len(all_from) > 1:
            suspicion_score += 0.3
            indicators.append(f"Multiple From headers detected ({len(all_from)}) — RFC 5322 violation")

        return {
            'from_address':        from_email,
            'return_path_address': return_path_email,
            'reply_to_address':    reply_to_email if reply_to else None,
            'sender_address':      sender_email if sender_header else None,
            'suspicion_score':     round(min(suspicion_score, 1.0), 2),
            'indicators':          indicators,
            'interpretation':      self._interpret_manipulation(suspicion_score),
        }

    # ------------------------------------------------------------------
    # SPF / DKIM / DMARC authentication
    # ------------------------------------------------------------------
    def analyze_authentication(self) -> Dict:
        """
        Analyze SPF, DKIM, DMARC authentication results.
        Parses both the Authentication-Results header (RFC 7601) and
        the dedicated Received-SPF header (RFC 7208).
        DMARC results appear only inside Authentication-Results — there
        is no standalone DMARC header in standard email.
        """
        auth_results_header = self.message.get('Authentication-Results', '')
        received_spf_header = self.message.get('Received-SPF', '')
        dkim_signature      = self.message.get('DKIM-Signature', '')

        # --- SPF ---
        spf_result = 'unknown'
        spf_detail = ''
        # Prefer Authentication-Results
        if auth_results_header:
            spf_match = re.search(r'spf=(pass|fail|softfail|neutral|none|permerror|temperror)',
                                  auth_results_header, re.IGNORECASE)
            if spf_match:
                spf_result = spf_match.group(1).lower()
        # Fallback to Received-SPF header (RFC 7208 §9.1)
        if spf_result == 'unknown' and received_spf_header:
            spf_match = re.match(r'\s*(pass|fail|softfail|neutral|none|permerror|temperror)',
                                 received_spf_header, re.IGNORECASE)
            if spf_match:
                spf_result = spf_match.group(1).lower()
            spf_detail = received_spf_header.strip()

        # --- DKIM ---
        dkim_result = 'unknown'
        dkim_domains: List[str] = []
        if auth_results_header:
            dkim_match = re.search(r'dkim=(pass|fail|neutral|none|policy|permerror|temperror)',
                                   auth_results_header, re.IGNORECASE)
            if dkim_match:
                dkim_result = dkim_match.group(1).lower()
        # If DKIM-Signature exists, parse the signing domain (d= tag)
        if dkim_signature:
            d_tags = re.findall(r'\bd=([^\s;]+)', dkim_signature)
            dkim_domains = [d.rstrip(';') for d in d_tags]
            # If we couldn't determine result from Auth-Results, treat presence as 'present'
            if dkim_result == 'unknown':
                dkim_result = 'present (result not in Authentication-Results)'

        # --- DMARC ---
        # DMARC verdict is ALWAYS inside Authentication-Results; no standalone header exists.
        dmarc_result = 'unknown'
        dmarc_policy = 'unknown'
        if auth_results_header:
            dmarc_match = re.search(r'dmarc=(pass|fail|none|quarantine|reject)',
                                    auth_results_header, re.IGNORECASE)
            if dmarc_match:
                dmarc_result = dmarc_match.group(1).lower()
            policy_match = re.search(r'dmarc=[^\s;]+[^;]*policy=([^\s;]+)',
                                     auth_results_header, re.IGNORECASE)
            if policy_match:
                dmarc_policy = policy_match.group(1).lower()

        # --- Composite authentication score ---
        auth_score = 0.0
        auth_notes: List[str] = []

        if spf_result == 'pass':
            auth_score += 0.33
        elif spf_result in ('fail', 'softfail'):
            auth_notes.append(f"SPF {spf_result} — sender not authorized by domain policy")
        elif spf_result == 'neutral':
            auth_notes.append("SPF neutral — domain makes no assertion")

        if dkim_result == 'pass':
            auth_score += 0.33
        elif dkim_result == 'fail':
            auth_notes.append("DKIM signature verification failed — email may be tampered")
        elif dkim_result == 'unknown' and not dkim_signature:
            auth_notes.append("No DKIM-Signature header — email was not signed")

        if dmarc_result == 'pass':
            auth_score += 0.34
        elif dmarc_result == 'fail':
            auth_notes.append("DMARC failed — email does not align with domain policy")
        elif dmarc_result == 'unknown':
            auth_notes.append("DMARC result not found in Authentication-Results")

        return {
            'spf': {
                'status': spf_result,
                'detail': spf_detail or received_spf_header,
            },
            'dkim': {
                'status': dkim_result,
                'signing_domains': dkim_domains,
                'signature_present': bool(dkim_signature),
            },
            'dmarc': {
                'status': dmarc_result,
                'policy': dmarc_policy,
            },
            'authentication_score': round(auth_score, 2),
            'authentication_notes': auth_notes,
            'raw_authentication_results': auth_results_header or 'Not found',
            'interpretation': self._interpret_authentication(auth_score),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _extract_email(self, header: str) -> str:
        """Extract bare email address from a header value."""
        if not header:
            return ''
        match = re.search(r'<(.+?)>', header)
        if match:
            return match.group(1).strip().lower()
        match = re.search(r'[\w\.\+\-]+@[\w\.\-]+\.\w+', header)
        if match:
            return match.group(0).strip().lower()
        return header.strip().lower()

    def _extract_domain(self, email_addr: str) -> str:
        """Extract domain from an email address."""
        if '@' in email_addr:
            return email_addr.split('@')[-1].lower()
        return ''

    def _is_meaningful_ip(self, ip: str) -> bool:
        """Return True if the IP is a real routable or private address (not 0.0.0.0)."""
        try:
            addr = ipaddress.ip_address(ip)
            return not addr.is_unspecified
        except ValueError:
            return False

    def _interpret_manipulation(self, score: float) -> str:
        if score < 0.3:
            return "Headers appear consistent and legitimate"
        elif score < 0.6:
            return "Some suspicious header indicators — verify sender identity"
        else:
            return "High likelihood of header manipulation or spoofing"

    def _interpret_authentication(self, score: float) -> str:
        if score >= 0.95:
            return "Full authentication — SPF, DKIM, and DMARC all passed"
        elif score >= 0.60:
            return "Partial authentication — some checks passed; review failed checks"
        elif score >= 0.30:
            return "Weak authentication — only one protocol passed"
        else:
            return "No authentication — email failed or skipped all security checks"

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------
    def run_complete_analysis(self) -> Dict:
        """Run complete header analysis."""
        return {
            'basic_headers':        self.extract_basic_headers(),
            'received_analysis':    self.analyze_received_headers(),
            'manipulation_detection': self.detect_header_manipulation(),
            'authentication':       self.analyze_authentication(),
        }
