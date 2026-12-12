import re
import socket
from typing import Dict, List, Any
from urllib.parse import urlparse


class InfraFingerprint:
    """Deep infrastructure fingerprinting — not just 'nginx', but exact version, config, and CVEs."""

    def __init__(self):
        self.server_patterns = {
            'nginx': {
                'pattern': r'nginx/?(\d+\.\d+[\.\d]*)?',
                'known_vulns': {
                    '1.0': ['CVE-2013-2028'],
                    '1.2': ['CVE-2013-4547'],
                    '1.4': ['CVE-2014-3616'],
                    '1.6': ['CVE-2017-7529'],
                    '1.12': ['CVE-2017-7529', 'CVE-2019-9511'],
                    '1.16': ['CVE-2019-20372'],
                    '1.18': ['CVE-2021-23017'],
                    '1.20': ['CVE-2022-41741', 'CVE-2022-41742'],
                    '1.24': ['CVE-2024-7347'],
                },
            },
            'apache': {
                'pattern': r'apache/?(\d+\.\d+[\.\d]*)?',
                'known_vulns': {
                    '2.2': ['CVE-2017-9798', 'CVE-2021-41773', 'CVE-2021-42013'],
                    '2.4': ['CVE-2021-41773', 'CVE-2021-42013', 'CVE-2021-44790'],
                },
            },
            'iis': {
                'pattern': r'microsoft-iis/?(\d+\.\d+)?',
                'known_vulns': {
                    '7.5': ['CVE-2015-1635'],
                    '8.5': ['CVE-2015-1635'],
                    '10.0': ['CVE-2017-7269'],
                },
            },
            'lighttpd': {
                'pattern': r'lighttpd/?(\d+\.\d+[\.\d]*)?',
                'known_vulns': {},
            },
            'openresty': {
                'pattern': r'openresty/?(\d+\.\d+[\.\d]*)?',
                'known_vulns': {},
            },
        }

    def fingerprint(self, url: str, headers: Dict, body: str) -> Dict:
        """Deep fingerprint of infrastructure."""
        result = {
            'url': url,
            'server': {},
            'cdn': {},
            'security_headers': {},
            'tls': {},
            'dns': {},
            'vulnerabilities': [],
        }
        
        h = {k.lower(): v for k, v in headers.items()}
        
        # Server detection
        server_header = h.get('server', '')
        for server_name, info in self.server_patterns.items():
            match = re.search(info['pattern'], server_header, re.I)
            if match:
                version = match.group(1) if match.group(1) else 'unknown'
                result['server'] = {
                    'name': server_name,
                    'version': version,
                    'header': server_header,
                }
                
                # Check for known vulnerabilities
                for vuln_version, cves in info['known_vulns'].items():
                    if version.startswith(vuln_version):
                        for cve in cves:
                            result['vulnerabilities'].append({
                                'cve': cve,
                                'component': f'{server_name}/{version}',
                                'severity': 'HIGH',
                            })
                break
        
        # CDN detection
        if 'cf-ray' in h or 'cf-cache-status' in h:
            result['cdn'] = {'name': 'Cloudflare', 'cf_ray': h.get('cf-ray', '')}
        elif 'x-amz-cf-id' in h or 'x-amz-cf-pop' in h:
            result['cdn'] = {'name': 'AWS CloudFront', 'pop': h.get('x-amz-cf-pop', '')}
        elif 'x-fastly-request-id' in h:
            result['cdn'] = {'name': 'Fastly'}
        elif 'x-akamai' in h:
            result['cdn'] = {'name': 'Akamai'}
        
        # Security headers analysis
        security_headers = {
            'content-security-policy': {'present': False, 'strength': 0},
            'strict-transport-security': {'present': False, 'strength': 0},
            'x-frame-options': {'present': False, 'strength': 0},
            'x-content-type-options': {'present': False, 'strength': 0},
            'referrer-policy': {'present': False, 'strength': 0},
            'permissions-policy': {'present': False, 'strength': 0},
        }
        
        for header_name in security_headers:
            if header_name in h:
                security_headers[header_name]['present'] = True
                value = h[header_name]
                # Analyze strength
                if header_name == 'strict-transport-security':
                    max_age = re.search(r'max-age=(\d+)', value)
                    if max_age:
                        age = int(max_age.group(1))
                        security_headers[header_name]['strength'] = min(age / 31536000, 1.0)
                elif header_name == 'content-security-policy':
                    directives = len(value.split(';'))
                    security_headers[header_name]['strength'] = min(directives / 10, 1.0)
                else:
                    security_headers[header_name]['strength'] = 0.5
        
        result['security_headers'] = security_headers
        
        # Powered-by detection
        powered_by = h.get('x-powered-by', '')
        if powered_by:
            result['vulnerabilities'].append({
                'type': 'info_disclosure',
                'detail': f'X-Powered-By: {powered_by}',
                'severity': 'LOW',
            })
        
        return result

    def get_stats(self) -> Dict:
        return {
            'server_patterns': len(self.server_patterns),
            'total_cves': sum(len(info['known_vulns']) for info in self.server_patterns.values()),
        }
