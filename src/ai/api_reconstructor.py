import re
import json
from typing import Dict, List, Any
from urllib.parse import urlparse
from collections import defaultdict


class APIReconstructor:
    """Reconstruct API schema from response patterns.
    
    Learns API structure by observing:
    - Response patterns
    - Parameter types
    - Error messages
    - Endpoint naming conventions
    """

    def __init__(self):
        self.schemas = defaultdict(lambda: {
            'endpoints': {},
            'parameters': defaultdict(dict),
            'auth_methods': [],
            'error_formats': [],
            'rate_limit_info': {},
        })

    def observe(self, url: str, request: Dict, response: Dict) -> Dict:
        """Observe an API request/response and learn from it."""
        domain = urlparse(url).netloc
        schema = self.schemas[domain]
        
        parsed = urlparse(url)
        path = parsed.path
        
        # Record endpoint
        if path not in schema['endpoints']:
            schema['endpoints'][path] = {
                'methods': set(),
                'parameters': set(),
                'response_types': set(),
                'status_codes': set(),
            }
        
        endpoint = schema['endpoints'][path]
        endpoint['methods'].add(request.get('method', 'GET'))
        endpoint['status_codes'].add(response.get('status', 0))
        
        # Detect parameters
        params = parse_qs(parsed.query)
        for param in params:
            endpoint['parameters'].add(param)
            self._infer_param_type(schema, param, params[param][0])
        
        # Detect response type
        ct = response.get('headers', {}).get('Content-Type', '')
        if 'json' in ct:
            endpoint['response_types'].add('json')
        elif 'xml' in ct:
            endpoint['response_types'].add('xml')
        elif 'html' in ct:
            endpoint['response_types'].add('html')
        
        # Detect auth method
        headers = response.get('headers', {})
        if 'www-authenticate' in {k.lower(): v for k, v in headers.items()}:
            auth = headers.get('WWW-Authenticate', '')
            if auth not in schema['auth_methods']:
                schema['auth_methods'].append(auth)
        
        return self._get_schema_summary(domain)

    def _infer_param_type(self, schema: Dict, param: str, value: str):
        """Infer parameter type from value."""
        if param not in schema['parameters']:
            schema['parameters'][param] = {'types': set(), 'examples': []}
        
        param_info = schema['parameters'][param]
        param_info['examples'].append(value[:100])
        
        # Infer type
        try:
            int(value)
            param_info['types'].add('integer')
        except:
            pass
        
        try:
            float(value)
            param_info['types'].add('float')
        except:
            pass
        
        if value.lower() in ('true', 'false', '0', '1'):
            param_info['types'].add('boolean')
        
        if re.match(r'^[a-f0-9-]{36}$', value):
            param_info['types'].add('uuid')
        
        if re.match(r'^\d{4}-\d{2}-\d{2}', value):
            param_info['types'].add('date')
        
        if '@' in value and '.' in value:
            param_info['types'].add('email')
        
        if value.startswith('http'):
            param_info['types'].add('url')
        
        if not param_info['types']:
            param_info['types'].add('string')

    def _get_schema_summary(self, domain: str) -> Dict:
        """Get schema summary for a domain."""
        schema = self.schemas[domain]
        
        endpoints_summary = {}
        for path, ep in schema['endpoints'].items():
            endpoints_summary[path] = {
                'methods': list(ep['methods']),
                'parameters': list(ep['parameters']),
                'response_types': list(ep['response_types']),
                'status_codes': list(ep['status_codes']),
            }
        
        params_summary = {}
        for param, info in schema['parameters'].items():
            params_summary[param] = {
                'types': list(info['types']),
                'examples': info['examples'][:3],
            }
        
        return {
            'domain': domain,
            'endpoints': endpoints_summary,
            'parameters': params_summary,
            'auth_methods': schema['auth_methods'],
            'total_endpoints': len(endpoints_summary),
            'total_parameters': len(params_summary),
        }

    def suggest_attacks(self, domain: str) -> List[Dict]:
        """Suggest attacks based on reconstructed schema."""
        schema = self.schemas.get(domain, {})
        suggestions = []
        
        # Check for IDOR-prone parameters
        for param, info in schema.get('parameters', {}).items():
            if 'integer' in info.get('types', []):
                if any(k in param.lower() for k in ['id', 'uid', 'user', 'account', 'order']):
                    suggestions.append({
                        'attack': 'IDOR',
                        'target': param,
                        'method': f'Enumerate {param}=1 to {param}=10000',
                        'severity': 'HIGH',
                    })
            
            if 'url' in info.get('types', []):
                suggestions.append({
                    'attack': 'SSRF',
                    'target': param,
                    'method': f'Set {param}=http://169.254.169.254/latest/meta-data/',
                    'severity': 'CRITICAL',
                })
        
        # Check for missing auth
        if not schema.get('auth_methods'):
            suggestions.append({
                'attack': 'Auth Bypass',
                'target': 'All endpoints',
                'method': 'No authentication detected — try accessing admin endpoints directly',
                'severity': 'HIGH',
            })
        
        return suggestions

    def get_all_schemas(self) -> Dict:
        """Get all reconstructed schemas."""
        result = {}
        for domain in self.schemas:
            result[domain] = self._get_schema_summary(domain)
        return result

# Import at top level
from urllib.parse import parse_qs