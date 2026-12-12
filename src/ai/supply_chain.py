import re
from typing import Dict, List, Any


class SupplyChainDetector:
    """Detect vulnerable libraries and supply chain attacks.
    
    Scans JavaScript bundles, CSS, and HTML for:
    - Library versions with known CVEs
    - CDN resources that could be compromised
    - Third-party scripts without integrity checks
    """

    KNOWN_VULNERABLE = {
        'jquery': {
            'vulnerable_versions': ['1.', '2.', '3.0', '3.1', '3.2', '3.3', '3.4'],
            'cves': ['CVE-2020-11022', 'CVE-2020-11023', 'CVE-2019-11358'],
            'fix': 'Upgrade to jQuery >= 3.5.0',
        },
        'angular': {
            'vulnerable_versions': ['1.0', '1.1', '1.2', '1.3', '1.4', '1.5', '1.6', '1.7'],
            'cves': ['CVE-2022-25869', 'CVE-2023-26117'],
            'fix': 'Upgrade to Angular >= 15',
        },
        'react': {
            'vulnerable_versions': ['0.13', '0.14', '15.', '16.0', '16.1', '16.2', '16.3'],
            'cves': ['CVE-2018-6341'],
            'fix': 'Upgrade to React >= 18',
        },
        'vue': {
            'vulnerable_versions': ['2.0', '2.1', '2.2', '2.3', '2.4', '2.5', '2.6'],
            'cves': ['CVE-2022-31139'],
            'fix': 'Upgrade to Vue >= 3',
        },
        'lodash': {
            'vulnerable_versions': ['4.0', '4.1', '4.2', '4.3', '4.4', '4.5', '4.6'],
            'cves': ['CVE-2020-8203', 'CVE-2021-23337'],
            'fix': 'Upgrade to lodash >= 4.17.21',
        },
        'bootstrap': {
            'vulnerable_versions': ['2.', '3.', '4.0', '4.1', '4.2', '4.3'],
            'cves': ['CVE-2019-8331', 'CVE-2018-14040'],
            'fix': 'Upgrade to Bootstrap >= 5.3',
        },
        'moment': {
            'vulnerable_versions': ['all'],
            'cves': ['CVE-2022-31129'],
            'fix': 'Replace with date-fns or dayjs',
        },
        'express': {
            'vulnerable_versions': ['3.', '4.0', '4.1', '4.2', '4.3', '4.4', '4.5', '4.6', '4.7', '4.8', '4.9', '4.10', '4.11', '4.12', '4.13', '4.14', '4.15', '4.16', '4.17'],
            'cves': ['CVE-2024-29041'],
            'fix': 'Upgrade to Express >= 4.19.2',
        },
        'webpack': {
            'vulnerable_versions': ['1.', '2.', '3.', '4.0', '4.1', '4.2', '4.3'],
            'cves': ['CVE-2023-28154'],
            'fix': 'Upgrade to Webpack >= 5.76',
        },
    }

    def scan_body(self, body: str, headers: Dict = None) -> List[Dict]:
        """Scan page body for vulnerable libraries."""
        findings = []
        
        # Detect libraries from script tags
        scripts = re.findall(r'<script[^>]*src=["\']([^"\']+)["\']', body, re.I)
        
        for script_url in scripts:
            # Check for known libraries in URL
            for lib_name, lib_info in self.KNOWN_VULNERABLE.items():
                if lib_name in script_url.lower():
                    # Try to extract version
                    version_match = re.search(rf'{lib_name}[.-]v?(\d+\.\d+[\.\d]*)', script_url, re.I)
                    version = version_match.group(1) if version_match else 'unknown'
                    
                    is_vulnerable = any(v in version for v in lib_info['vulnerable_versions'])
                    
                    findings.append({
                        'type': 'library_detected',
                        'library': lib_name,
                        'version': version,
                        'url': script_url,
                        'vulnerable': is_vulnerable,
                        'cves': lib_info['cves'] if is_vulnerable else [],
                        'fix': lib_info['fix'] if is_vulnerable else 'Keep updated',
                        'severity': 'HIGH' if is_vulnerable else 'INFO',
                    })
        
        # Check for SRI (Subresource Integrity)
        scripts_without_sri = re.findall(r'<script[^>]*src=["\']([^"\']+)["\'][^>]*(?!integrity=)', body, re.I)
        if scripts_without_sri:
            findings.append({
                'type': 'missing_sri',
                'count': len(scripts_without_sri),
                'severity': 'MEDIUM',
                'detail': f'{len(scripts_without_sri)} scripts without Subresource Integrity',
                'fix': 'Add integrity="sha384-..." attribute to script tags',
            })
        
        # Check for inline scripts (XSS risk)
        inline_scripts = re.findall(r'<script(?![^>]*src=)[^>]*>(.*?)</script>', body, re.DOTALL | re.I)
        if inline_scripts:
            findings.append({
                'type': 'inline_scripts',
                'count': len(inline_scripts),
                'severity': 'MEDIUM',
                'detail': f'{len(inline_scripts)} inline scripts (CSP bypass risk)',
            })
        
        return findings

    def get_stats(self) -> Dict:
        return {
            'known_libraries': len(self.KNOWN_VULNERABLE),
            'total_cves': sum(len(lib['cves']) for lib in self.KNOWN_VULNERABLE.values()),
        }