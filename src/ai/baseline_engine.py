import requests
import time
import re
from typing import Dict, List, Any, Tuple
from urllib.parse import urlparse, urlencode


class BaselineEngine:
    """Baseline comparison engine — fixes false positives.
    
    Before claiming a payload worked, this engine:
    1. Gets baseline response (no payload)
    2. Sends payload
    3. Compares responses
    4. Only reports if response ACTUALLY changed
    """

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.baselines = {}

    def get_baseline(self, url: str) -> Dict:
        """Get baseline response for comparison."""
        if url in self.baselines:
            return self.baselines[url]
        
        try:
            resp = self.session.get(url, timeout=self.timeout)
            baseline = {
                'status': resp.status_code,
                'size': len(resp.text),
                'body': resp.text,
                'headers': dict(resp.headers),
                'word_count': len(resp.text.split()),
                'line_count': len(resp.text.split('\n')),
            }
            # Count specific patterns in baseline
            baseline['count_49'] = resp.text.count('49')
            baseline['count_script'] = len(re.findall(r'<script', resp.text, re.I))
            baseline['count_alert'] = len(re.findall(r'alert\(', resp.text, re.I))
            baseline['count_error'] = len(re.findall(r'error|exception|traceback', resp.text, re.I))
            baseline['hash'] = hash(resp.text[:5000])
            
            self.baselines[url] = baseline
            return baseline
        except Exception as e:
            return {'error': str(e), 'status': 0, 'size': 0, 'body': ''}

    def test_payload(self, url: str, param: str, payload: str, 
                     expected_indicator: str = None) -> Dict:
        """Test a payload and compare with baseline."""
        baseline = self.get_baseline(url)
        if 'error' in baseline:
            return {'vulnerable': False, 'reason': 'baseline_failed'}
        
        # Build URL with payload
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        test_url = f"{base_url}?{param}={payload}"
        
        try:
            resp = self.session.get(test_url, timeout=self.timeout)
            resp_body = resp.text
            
            result = {
                'url': test_url,
                'param': param,
                'payload': payload,
                'baseline_size': baseline['size'],
                'response_size': len(resp_body),
                'size_diff': len(resp_body) - baseline['size'],
                'status_changed': resp.status_code != baseline['status'],
                'vulnerable': False,
                'confidence': 0,
                'evidence': '',
            }
            
            # Check 1: Response size changed significantly
            if abs(result['size_diff']) > 100:
                result['confidence'] += 0.3
                result['evidence'] += f'Size changed by {result["size_diff"]} bytes. '
            
            # Check 2: Status code changed
            if result['status_changed']:
                result['confidence'] += 0.2
                result['evidence'] += f'Status {baseline["status"]}->{resp.status_code}. '
            
            # Check 3: Expected indicator found AND not in baseline
            if expected_indicator:
                baseline_count = baseline['body'].count(expected_indicator)
                resp_count = resp_body.count(expected_indicator)
                
                if resp_count > baseline_count:
                    result['confidence'] += 0.5
                    result['evidence'] += f'Indicator "{expected_indicator}" appeared {resp_count - baseline_count} new times. '
                    result['indicator_found'] = True
                else:
                    result['indicator_found'] = False
            
            # Check 4: Payload reflected without encoding
            if payload in resp_body and payload not in baseline['body']:
                result['confidence'] += 0.4
                result['evidence'] += f'Payload reflected in response. '
            
            # Check 5: SQL error messages appeared
            sql_errors = ['sql syntax', 'mysql_', 'postgresql', 'sqlite', 'ORA-', 'unclosed quotation']
            for err in sql_errors:
                baseline_has = err.lower() in baseline['body'].lower()
                resp_has = err.lower() in resp_body.lower()
                if resp_has and not baseline_has:
                    result['confidence'] += 0.6
                    result['evidence'] += f'SQL error appeared: {err}. '
                    result['vulnerable'] = True
                    break
            
            # Check 6: New error messages
            error_patterns = ['stack trace', 'exception', 'traceback', 'xdebug', 'warning:', 'fatal error']
            for pat in error_patterns:
                if pat in resp_body.lower() and pat not in baseline['body'].lower():
                    result['confidence'] += 0.3
                    result['evidence'] += f'Error message appeared: {pat}. '
            
            # Check 7: Command execution indicators
            cmd_indicators = ['root:', 'uid=', 'gid=', 'www-data', 'nt authority']
            for ind in cmd_indicators:
                if ind in resp_body.lower() and ind not in baseline['body'].lower():
                    result['confidence'] += 0.8
                    result['evidence'] += f'Command output: {ind}. '
                    result['vulnerable'] = True
                    break
            
            # Check 8: Cloud metadata
            cloud_indicators = ['ami-', 'instance-id', 'AccessKeyId', 'SecretAccessKey']
            for ind in cloud_indicators:
                if ind in resp_body and ind not in baseline['body']:
                    result['confidence'] += 0.9
                    result['evidence'] += f'Cloud metadata: {ind}. '
                    result['vulnerable'] = True
                    break
            
            # Final verdict
            if result['confidence'] >= 0.5:
                result['vulnerable'] = True
            
            result['confidence'] = min(result['confidence'], 1.0)
            return result
            
        except Exception as e:
            return {'vulnerable': False, 'reason': str(e)}

    def test_unique_marker(self, url: str, param: str, marker_payload: str, 
                           expected_value: str) -> Dict:
        """Test with unique marker to eliminate false positives.
        
        Example: marker_payload='{{7*77777}}' expected_value='54444329'
        Only reports SSTI if 54444329 appears AND was NOT in baseline.
        """
        baseline = self.get_baseline(url)
        if 'error' in baseline:
            return {'vulnerable': False, 'reason': 'baseline_failed'}
        
        # Check if expected value already in baseline
        if expected_value in baseline['body']:
            return {
                'vulnerable': False,
                'reason': f'Expected value "{expected_value}" already in baseline',
                'false_positive': True,
            }
        
        # Test with unique marker
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        test_url = f"{base_url}?{param}={marker_payload}"
        
        try:
            resp = self.session.get(test_url, timeout=self.timeout)
            
            if expected_value in resp.text:
                return {
                    'vulnerable': True,
                    'confidence': 0.99,
                    'evidence': f'Unique marker {expected_value} found in response (NOT in baseline)',
                    'url': test_url,
                    'marker': marker_payload,
                    'expected': expected_value,
                }
            else:
                return {
                    'vulnerable': False,
                    'reason': f'Unique marker {expected_value} not found',
                }
        except Exception as e:
            return {'vulnerable': False, 'reason': str(e)}

    def batch_test(self, url: str, param: str, payloads: List[Dict]) -> List[Dict]:
        """Test multiple payloads against baseline."""
        results = []
        for p in payloads:
            result = self.test_payload(
                url, param, 
                p.get('payload', ''),
                p.get('expected', None)
            )
            result['payload_name'] = p.get('name', 'unknown')
            results.append(result)
            time.sleep(0.2)
        return results

    def clear_cache(self):
        """Clear baseline cache."""
        self.baselines.clear()
