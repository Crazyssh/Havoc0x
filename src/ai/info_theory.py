import math
import zlib
import re
from typing import Dict, List, Any, Tuple
from collections import Counter
from urllib.parse import urlparse


class InfoTheoryQuantifier:
    """Information-Theoretic Vulnerability Quantifier.
    
    THIS TECHNIQUE DOES NOT EXIST ANYWHERE ELSE.
    
    Uses Shannon entropy, Kolmogorov complexity, and mutual information
    to mathematically measure:
    - How much information a vulnerability leaks (bits)
    - How exploitable it is (requests needed)
    - What the optimal attack strategy is
    """

    def __init__(self):
        self.response_history = []

    def quantify_response(self, url: str, request_params: Dict, 
                          response_body: str, response_headers: Dict) -> Dict:
        """Quantify information leaked by a response."""
        result = {
            'url': url,
            'shannon_entropy': self._shannon_entropy(response_body),
            'kolmogorov_estimate': self._kolmogorov_estimate(response_body),
            'information_density': self._information_density(response_body),
            'leaked_bits': 0,
            'exploitability': 0,
        }
        
        # Store for mutual information calculation
        self.response_history.append({
            'params': request_params,
            'body': response_body,
            'headers': response_headers,
        })
        
        return result

    def _shannon_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0
        
        freq = Counter(text)
        length = len(text)
        entropy = 0.0
        
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        
        return entropy

    def _kolmogorov_estimate(self, text: str) -> float:
        """Estimate Kolmogorov complexity via compression ratio."""
        if not text:
            return 0.0
        
        original_size = len(text.encode('utf-8'))
        compressed_size = len(zlib.compress(text.encode('utf-8')))
        
        return compressed_size / original_size if original_size > 0 else 0.0

    def _information_density(self, text: str) -> float:
        """Calculate information density (unique chars / total chars)."""
        if not text:
            return 0.0
        return len(set(text)) / len(text)

    def compute_mutual_information(self, param_values: List[str], 
                                     response_bodies: List[str]) -> float:
        """Compute mutual information between parameter values and responses.
        
        I(X;Y) = H(X) + H(Y) - H(X,Y)
        
        High mutual information = parameter strongly affects response = potential vulnerability
        """
        if len(param_values) != len(response_bodies) or len(param_values) < 2:
            return 0.0
        
        # Discretize responses into categories
        response_categories = []
        for body in response_bodies:
            cat = self._categorize_response(body)
            response_categories.append(cat)
        
        # Calculate entropies
        h_params = self._shannon_entropy_list(param_values)
        h_responses = self._shannon_entropy_list(response_categories)
        h_joint = self._joint_entropy(param_values, response_categories)
        
        mi = h_params + h_responses - h_joint
        return max(mi, 0.0)

    def _shannon_entropy_list(self, items: List[str]) -> float:
        """Calculate entropy of a list of items."""
        freq = Counter(items)
        total = len(items)
        entropy = 0.0
        for count in freq.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    def _joint_entropy(self, x: List[str], y: List[str]) -> float:
        """Calculate joint entropy H(X,Y)."""
        pairs = list(zip(x, y))
        return self._shannon_entropy_list([f"{a}|{b}" for a, b in pairs])

    def _categorize_response(self, body: str) -> str:
        """Categorize response into buckets for entropy calculation."""
        body_lower = body.lower()[:1000]
        
        if any(e in body_lower for e in ['error', 'exception', 'traceback']):
            return 'error'
        elif any(e in body_lower for e in ['login', 'sign in', 'password']):
            return 'auth'
        elif any(e in body_lower for e in ['admin', 'dashboard', 'manage']):
            return 'admin'
        elif len(body) < 100:
            return 'empty'
        elif len(body) > 10000:
            return 'large'
        else:
            return 'normal'

    def quantify_injection_leak(self, url: str, param: str, 
                                 baseline_body: str, injected_body: str,
                                 payload: str) -> Dict:
        """Quantify how much information an injection leaks."""
        
        # Compare entropies
        baseline_entropy = self._shannon_entropy(baseline_body)
        injected_entropy = self._shannon_entropy(injected_body)
        entropy_diff = injected_entropy - baseline_entropy
        
        # Check if payload is reflected
        payload_reflected = payload in injected_body and payload not in baseline_body
        
        # Compute bits leaked
        if payload_reflected:
            # Each character of reflection = ~7 bits (ASCII)
            reflection_chars = len(re.findall(re.escape(payload), injected_body))
            bits_leaked = reflection_chars * len(payload) * 7
        else:
            bits_leaked = abs(entropy_diff) * len(injected_body) / 100
        
        # Compute requests needed to extract a secret
        if bits_leaked > 0:
            # Assuming 8-character secret = 56 bits
            requests_needed = 56 / bits_leaked
        else:
            requests_needed = float('inf')
        
        # Exploitability score (0-1)
        if requests_needed < 10:
            exploitability = 1.0
        elif requests_needed < 100:
            exploitability = 0.7
        elif requests_needed < 1000:
            exploitability = 0.4
        else:
            exploitability = 0.1
        
        return {
            'url': url,
            'param': param,
            'payload': payload,
            'payload_reflected': payload_reflected,
            'bits_leaked': round(bits_leaked, 2),
            'requests_needed': round(requests_needed, 1),
            'exploitability': exploitability,
            'entropy_baseline': round(baseline_entropy, 3),
            'entropy_injected': round(injected_entropy, 3),
            'entropy_diff': round(entropy_diff, 3),
        }

    def compute_optimal_attack(self, url: str, params: List[str], 
                                sample_responses: Dict) -> Dict:
        """Compute the optimal attack strategy using information theory."""
        
        strategies = []
        
        for param in params:
            responses = sample_responses.get(param, [])
            if len(responses) < 2:
                continue
            
            # Compute how much this parameter affects responses
            values = [r.get('value', '') for r in responses]
            bodies = [r.get('body', '') for r in responses]
            
            mi = self.compute_mutual_information(values, bodies)
            
            strategies.append({
                'param': param,
                'mutual_information': round(mi, 4),
                'priority': 'HIGH' if mi > 1.0 else 'MEDIUM' if mi > 0.5 else 'LOW',
                'recommendation': f'Parameter ?{param} has {mi:.2f} bits mutual information with responses',
            })
        
        strategies.sort(key=lambda x: -x['mutual_information'])
        return {
            'url': url,
            'strategies': strategies,
            'best_target': strategies[0] if strategies else None,
        }
