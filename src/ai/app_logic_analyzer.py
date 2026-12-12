import re
import requests
import time
import json
from typing import Dict, List, Any
from urllib.parse import urlparse, urljoin, parse_qs


class AppLogicAnalyzer:
    """Application Logic Analyzer — understands HOW apps work and finds LOGIC flaws.
    
    This is what makes a human hacker better than a scanner:
    - Understands the PURPOSE of the application
    - Maps the WORKFLOW (login -> dashboard -> payment)
    - Finds LOGIC flaws (skip steps, modify values, race conditions)
    - Discovers HIDDEN functionality
    - Predicts DEVELOPER MISTAKES
    """

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.app_model = {}

    def analyze_app(self, url: str) -> Dict:
        """Deep analysis of application logic."""
        print(f"\n  [LOGIC] Analyzing application logic of {url}...")
        
        # Step 1: Understand what the app does
        purpose = self._understand_purpose(url)
        
        # Step 2: Map the workflow
        workflow = self._map_workflow(url)
        
        # Step 3: Find logic flaws
        flaws = self._find_logic_flaws(url, purpose, workflow)
        
        # Step 4: Predict developer mistakes
        mistakes = self._predict_mistakes(url, purpose)
        
        # Step 5: Find hidden functionality
        hidden = self._find_hidden_functionality(url)
        
        self.app_model = {
            'url': url,
            'purpose': purpose,
            'workflow': workflow,
            'flaws': flaws,
            'mistakes': mistakes,
            'hidden': hidden,
        }
        
        return self.app_model

    def _understand_purpose(self, url: str) -> Dict:
        """Understand what the application does."""
        try:
            resp = self.session.get(url, timeout=self.timeout)
            body = resp.text.lower()[:10000]
            
            purpose = {'type': 'unknown', 'features': [], 'tech': {}}
            
            # Detect app type
            if any(k in body for k in ['shop', 'cart', 'buy', 'price', 'product', 'checkout']):
                purpose['type'] = 'e-commerce'
                purpose['features'].extend(['cart', 'payment', 'product_catalog'])
            elif any(k in otp_body for k in ['otp', 'sms', 'phone', 'verification', 'number']):
                purpose['type'] = 'otp_service'
                purpose['features'].extend(['sms_verification', 'virtual_numbers'])
            elif any(k in body for k in ['login', 'register', 'profile', 'dashboard']):
                purpose['type'] = 'web_app'
                purpose['features'].extend(['auth', 'user_profiles'])
            elif any(k in body for k in ['api', 'endpoint', 'json', 'rest']):
                purpose['type'] = 'api_service'
                purpose['features'].extend(['rest_api', 'json_responses'])
            elif any(k in body for k in ['blog', 'post', 'article', 'comment']):
                purpose['type'] = 'cms'
                purpose['features'].extend(['content_creation', 'comments'])
            elif any(k in body for k in ['bank', 'finance', 'transfer', 'balance']):
                purpose['type'] = 'fintech'
                purpose['features'].extend(['transactions', 'balance_check'])
            
            # Detect tech
            h = {k.lower(): v for k, v in resp.headers.items()}
            purpose['tech'] = {
                'server': h.get('server', 'unknown'),
                'language': 'PHP' if '.php' in body else 'Python' if 'django' in body or 'flask' in body else 'Node' if 'express' in body else 'unknown',
                'framework': 'WordPress' if 'wp-content' in body else 'Laravel' if 'laravel' in body else 'React' if 'react' in body else 'Vue' if 'vue' in body else 'unknown',
            }
            
            # Detect sensitive features
            if 'password' in body: purpose['features'].append('password_management')
            if 'payment' in body or 'transfer' in body: purpose['features'].append('financial')
            if 'upload' in body: purpose['features'].append('file_upload')
            if 'admin' in body: purpose['features'].append('admin_panel')
            if '/api/' in body: purpose['features'].append('api_endpoints')
            
            return purpose
        except:
            return {'type': 'unknown', 'features': [], 'tech': {}}

    def _map_workflow(self, url: str) -> List[Dict]:
        """Map the application workflow."""
        workflow = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Common workflow paths
        workflow_paths = [
            {'path': '/', 'step': 'landing', 'description': 'Landing page'},
            {'path': '/login', 'step': 'auth', 'description': 'Authentication'},
            {'path': '/register', 'step': 'auth', 'description': 'Registration'},
            {'path': '/dashboard', 'step': 'main', 'description': 'Main dashboard'},
            {'path': '/profile', 'step': 'user', 'description': 'User profile'},
            {'path': '/settings', 'step': 'user', 'description': 'Settings'},
            {'path': '/admin', 'step': 'admin', 'description': 'Admin panel'},
            {'path': '/api', 'step': 'api', 'description': 'API root'},
            {'path': '/payment', 'step': 'financial', 'description': 'Payment'},
            {'path': '/cart', 'step': 'financial', 'description': 'Shopping cart'},
            {'path': '/checkout', 'step': 'financial', 'description': 'Checkout'},
        ]
        
        for wp in workflow_paths:
            try:
                target = urljoin(base, wp['path'])
                resp = self.session.get(target, timeout=self.timeout, allow_redirects=False)
                
                if resp.status_code == 200 and len(resp.text) > 100:
                    workflow.append({
                        'path': wp['path'],
                        'step': wp['step'],
                        'description': wp['description'],
                        'status': resp.status_code,
                        'size': len(resp.text),
                        'accessible': True,
                    })
                elif resp.status_code in [301, 302]:
                    workflow.append({
                        'path': wp['path'],
                        'step': wp['step'],
                        'description': wp['description'],
                        'status': resp.status_code,
                        'redirect': resp.headers.get('Location', ''),
                        'accessible': False,
                    })
            except:
                pass
            time.sleep(0.2)
        
        return workflow

    def _find_logic_flaws(self, url: str, purpose: Dict, workflow: List) -> List[Dict]:
        """Find logic flaws based on app purpose and workflow."""
        flaws = []
        
        app_type = purpose.get('type', 'unknown')
        features = purpose.get('features', [])
        
        # E-commerce logic flaws
        if app_type == 'e-commerce' or 'financial' in features:
            flaws.extend([
                {'type': 'price_manipulation', 'severity': 'CRITICAL',
                 'detail': 'Test: Change price in request (price=0, price=-100)',
                 'confidence': 0.7},
                {'type': 'race_condition', 'severity': 'CRITICAL',
                 'detail': 'Test: Send 100 concurrent purchase requests',
                 'confidence': 0.6},
                {'type': 'coupon_abuse', 'severity': 'HIGH',
                 'detail': 'Test: Reuse coupon code, stack coupons',
                 'confidence': 0.5},
                {'type': 'negative_quantity', 'severity': 'HIGH',
                 'detail': 'Test: Set quantity=-1 for credit',
                 'confidence': 0.5},
            ])
        
        # Auth logic flaws
        if 'auth' in features:
            flaws.extend([
                {'type': 'password_reset_poisoning', 'severity': 'CRITICAL',
                 'detail': 'Test: Change Host header during password reset',
                 'confidence': 0.6},
                {'type': 'session_fixation', 'seems': 'HIGH',
                 'detail': 'Test: Set session cookie before victim logs in',
                 'confidence': 0.5},
                {'type': 'oauth_redirect', 'severity': 'CRITICAL',
                 'detail': 'Test: Change redirect_uri to attacker domain',
                 'confidence': 0.5},
            ])
        
        # API logic flaws
        if 'api_endpoints' in features:
            flaws.extend([
                {'type': 'mass_assignment', 'severity': 'HIGH',
                 'detail': 'Test: Add role=admin to registration request',
                 'confidence': 0.6},
                {'type': 'idor', 'severity': 'HIGH',
                 'detail': 'Test: Change user_id in API calls',
                 'confidence': 0.7},
                {'type': 'broken_function_level', 'severity': 'HIGH',
                 'detail': 'Test: Access admin API endpoints as regular user',
                 'confidence': 0.6},
            ])
        
        # File upload logic flaws
        if 'file_upload' in features:
            flaws.extend([
                {'type': 'unrestricted_upload', 'severity': 'CRITICAL',
                 'detail': 'Test: Upload .php, .svg, .html files',
                 'confidence': 0.7},
                {'type': 'zip_slip', 'severity': 'CRITICAL',
                 'detail': 'Test: Upload zip with ../../ paths',
                 'confidence': 0.5},
            ])
        
        # Admin panel logic flaws
        if 'admin_panel' in features:
            flaws.extend({
                {'type': 'admin_no_auth', 'severity': 'CRITICAL',
                 'detail': 'Test: Access /admin directly without login',
                 'confidence': 0.5},
                {'type': 'privilege_escalation', 'severity': 'CRITICAL',
                 'detail': 'Test: Change role=user to role=admin',
                 'confidence': 0.6},
            })
        
        return flaws

    def _predict_mistakes(self, url: str, purpose: Dict) -> List[Dict]:
        """Predict common developer mistakes based on app type."""
        mistakes = []
        
        tech = purpose.get('tech', {})
        lang = tech.get('language', '')
        framework = tech.get('framework', '')
        
        # PHP mistakes
        if lang == 'PHP':
            mistakes.extend([
                {'mistake': 'Type juggling', 'detail': 'Test: password=0e99999 matches 0e12345',
                 'confidence': 0.6},
                {'mistake': 'File inclusion', 'detail': 'Test: ?page=php://filter/convert.base64-encode/resource=index.php',
                 'confidence': 0.5},
                {'mistake': 'Deserialization', 'detail': 'Test: O:8:"stdClass":0:{}',
                 'confidence': 0.4},
            ])
        
        # Python/Django mistakes
        if lang == 'Python' or framework in ['Django', 'Flask']:
            mistakes.extend([
                {'mistake': 'SSTI', 'detail': 'Test: {{7*77777}} in template fields',
                 'confidence': 0.7},
                {'mistake': 'Pickle deserialization', 'detail': 'Test: Python pickle RCE',
                 'confidence': 0.4},
                {'mistake': 'Debug mode', 'detail': 'Test: Access /debug or /console',
                 'confidence': 0.5},
            ])
        
        # Node.js mistakes
        if lang == 'Node' or framework in ['Express', 'React', 'Vue']:
            mistakes.extend([
                {'mistake': 'Prototype pollution', 'detail': 'Test: {"__proto__":{"admin":true}}',
                 'confidence': 0.6},
                {'mistake': 'Open redirect', 'detail': 'Test: ?redirect=https://evil.com',
                 'confidence': 0.5},
                {'mistake': 'NoSQL injection', 'detail': 'Test: {"$gt":""} in login',
                 'confidence': 0.5},
            ])
        
        # WordPress mistakes
        if framework == 'WordPress':
            mistakes.extend([
                {'mistake': 'xmlrpc.php', 'detail': 'Test: POST to /xmlrpc.php for brute force',
                 'confidence': 0.7},
                {'mistake': 'User enumeration', 'detail': 'Test: /?author=1 reveals usernames',
                 'confidence': 0.6},
                {'mistake': 'Plugin vulnerabilities', 'detail': 'Test: Check /wp-content/plugins/ for outdated plugins',
                 'confidence': 0.5},
            ])
        
        return mistakes

    def _find_hidden_functionality(self, url: str) -> List[Dict]:
        """Find hidden functionality that might be exploitable."""
        hidden = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        hidden_paths = [
            ('/api/v1/users', 'User API', 'Test IDOR'),
            ('/api/v1/admin', 'Admin API', 'Test auth bypass'),
            ('/api/v1/config', 'Config API', 'Test info leak'),
            ('/api/v1/debug', 'Debug API', 'Test debug access'),
            ('/api/v1/internal', 'Internal API', 'Test unauthorized access'),
            ('/.well-known/', 'Well-known', 'Check security.txt, openid-config'),
            ('/graphql', 'GraphQL', 'Test introspection'),
            ('/swagger.json', 'Swagger', 'API docs exposure'),
            ('/openapi.json', 'OpenAPI', 'API docs exposure'),
            ('/actuator', 'Spring Actuator', 'Health/env exposure'),
            ('/console', 'Debug console', 'Interactive access'),
            ('/phpinfo.php', 'PHP info', 'Config exposure'),
            ('/server-status', 'Apache status', 'Info exposure'),
            ('/server-info', 'Apache info', 'Info exposure'),
        ]
        
        for path, name, test in hidden_paths:
            try:
                target = urljoin(base, path)
                resp = self.session.get(target, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 50:
                    hidden.append({
                        'path': path,
                        'name': name,
                        'test': test,
                        'status': resp.status_code,
                        'size': len(resp.text),
                    })
                    print(f"    [FOUND] {name}: {path}")
            except:
                pass
            time.sleep(0.1)
        
        return hidden

    def generate_attack_plan(self) -> List[Dict]:
        """Generate attack plan based on analysis."""
        plan = []
        
        # Based on purpose
        purpose = self.app_model.get('purpose', {})
        if purpose.get('type') == 'e-commerce':
            plan.append({'action': 'Test price manipulation', 'priority': 'HIGH'})
            plan.append({'action': 'Test race condition on checkout', 'priority': 'HIGH'})
        
        # Based on flaws
        for flaw in self.app_model.get('flaws', []):
            plan.append({
                'action': flaw['detail'],
                'priority': flaw['severity'],
                'confidence': flaw['confidence'],
            })
        
        # Based on mistakes
        for mistake in self.app_model.get('mistakes', []):
            plan.append({
                'action': mistake['detail'],
                'priority': 'HIGH',
                'confidence': mistake['confidence'],
            })
        
        # Based on hidden functionality
        for item in self.app_model.get('hidden', []):
            plan.append({
                'action': f"Test {item['name']}: {item['test']}",
                'priority': 'MEDIUM',
            })
        
        plan.sort(key=lambda x: -x.get('confidence', 0))
        return plan
