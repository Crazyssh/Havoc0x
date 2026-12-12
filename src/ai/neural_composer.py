import re
import json
import os
import random
import time
from typing import Dict, List, Any, Tuple
from collections import defaultdict


class NeuralExploitComposer:
    """Neural Exploit Composer — composes novel exploits using neural network principles.
    
    Like how neural networks combine features to recognize patterns,
    this engine combines attack techniques to create novel exploits.
    
    Architecture:
    - Input Layer: Known attack techniques (nodes)
    - Hidden Layers: Combination rules (edges)
    - Output Layer: Novel exploit chains
    - Backpropagation: Feedback from successful/failed attacks
    """

    def __init__(self):
        # Attack technique "neurons"
        self.techniques = {
            'recon': ['endpoint_discovery', 'tech_fingerprint', 'subdomain_enum'],
            'injection': ['xss', 'sqli', 'ssti', 'nosqli', 'ldap', 'xpath', 'xxe'],
            'auth': ['cookie_bypass', 'jwt_attack', 'session_fixation', 'oauth_abuse'],
            'access': ['idor', 'privilege_escalation', 'mass_assignment', 'bola'],
            'server': ['ssrf', 'rfi', 'lfi', 'rce', 'deserialization'],
            'client': ['csrf', 'clickjacking', 'open_redirect', 'tabnabbing'],
            'infrastructure': ['cors', 'cache_poison', 'smuggling', 'host_header'],
            'logic': ['race_condition', 'price_manipulation', 'step_bypass', 'rate_limit'],
        }
        
        # Combination weights (neural connections)
        self.weights = defaultdict(lambda: defaultdict(float))
        self._initialize_weights()
        
        # Learning history
        self.success_history = []
        self.failure_history = []

    def _initialize_weights(self):
        """Initialize neural connection weights between techniques."""
        # Strong connections (common chains)
        strong = [
            ('xss', 'cookie_bypass', 0.9),
            ('sqli', 'idor', 0.8),
            ('ssti', 'rce', 0.95),
            ('ssrf', 'rce', 0.85),
            ('idor', 'privilege_escalation', 0.9),
            ('cookie_bypass', 'privilege_escalation', 0.85),
            ('csrf', 'privilege_escalation', 0.8),
            ('cors', 'cookie_bypass', 0.7),
            ('clickjacking', 'csrf', 0.8),
            ('open_redirect', 'cookie_bypass', 0.7),
            ('race_condition', 'price_manipulation', 0.9),
            ('jwt_attack', 'privilege_escalation', 0.9),
            ('xxe', 'ssrf', 0.8),
            ('nosqli', 'auth_bypass', 0.85),
            ('smuggling', 'xss', 0.7),
        ]
        
        for src, dst, weight in strong:
            self.weights[src][dst] = weight
            self.weights[dst][src] = weight * 0.5  # Reverse is weaker

    def compose_exploit(self, available_techniques: List[str], goal: str = 'max_impact') -> List[Dict]:
        """Compose novel exploit chains from available techniques."""
        chains = []
        
        # Find all possible chains
        for start in available_techniques:
            for end in available_techniques:
                if start != end:
                    chain = self._find_chain(start, end, available_techniques)
                    if chain and len(chain) >= 2:
                        impact = self._compute_impact(chain)
                        chains.append({
                            'chain': chain,
                            'impact': impact,
                            'techniques': len(chain),
                            'novelty': self._compute_novelty(chain),
                        })
        
        # Sort by impact
        chains.sort(key=lambda x: -x['impact'])
        
        # Return top chains
        return chains[:20]

    def _find_chain(self, start: str, end: str, available: List[str], 
                    visited: set = None, depth: int = 0) -> List[str]:
        """Find a chain of techniques from start to end."""
        if visited is None:
            visited = set()
        if depth > 5:
            return None
        if start == end:
            return [start]
        
        visited.add(start)
        
        # Get connected techniques
        connections = self.weights.get(start, {})
        sorted_connections = sorted(connections.items(), key=lambda x: -x[1])
        
        for next_tech, weight in sorted_connections:
            if next_tech in visited or next_tech not in available:
                continue
            if weight < 0.3:
                continue
            
            chain = self._find_chain(next_tech, end, available, visited, depth + 1)
            if chain:
                return [start] + chain
        
        return None

    def _compute_impact(self, chain: List[str]) -> float:
        """Compute the impact of an exploit chain."""
        impact_scores = {
            'rce': 1.0, 'ssti': 0.95, 'sqli': 0.9, 'ssrf': 0.85,
            'xss': 0.7, 'idor': 0.75, 'csrf': 0.6, 'cors': 0.65,
            'cookie_bypass': 0.8, 'jwt_attack': 0.85, 'privilege_escalation': 0.9,
            'race_condition': 0.75, 'smuggling': 0.85, 'xxe': 0.8,
            'open_redirect': 0.5, 'clickjacking': 0.55, 'mass_assignment': 0.7,
            'nosqli': 0.85, 'ldap': 0.8, 'xpath': 0.7,
        }
        
        # Chain impact = sum of individual impacts * synergy bonus
        total = sum(impact_scores.get(t, 0.5) for t in chain)
        synergy = 1.0 + (len(chain) - 1) * 0.2  # More steps = more synergy
        
        return total * synergy

    def _compute_novelty(self, chain: List[str]) -> float:
        """Compute how novel this chain is."""
        chain_key = '->'.join(sorted(chain))
        
        # Check against known chains
        known_chains = [
            'xss->cookie_bypass', 'sqli->idor', 'ssti->rce',
            'ssrf->rce', 'idor->privilege_escalation',
        ]
        
        if chain_key in known_chains:
            return 0.3
        
        # Longer chains are more novel
        return min(0.5 + len(chain) * 0.15, 1.0)

    def learn_from_result(self, chain: List[str], success: bool):
        """Learn from exploit result (backpropagation)."""
        if success:
            self.success_history.append(chain)
            # Strengthen connections
            for i in range(len(chain) - 1):
                self.weights[chain[i]][chain[i+1]] = min(
                    self.weights[chain[i]][chain[i+1]] + 0.1, 1.0
                )
        else:
            self.failure_history.append(chain)
            # Weaken connections
            for i in range(len(chain) - 1):
                self.weights[chain[i]][chain[i+1]] = max(
                    self.weights[chain[i]][chain[i+1]] - 0.05, 0.0
                )

    def generate_novel_chains(self, num: int = 10) -> List[Dict]:
        """Generate completely novel exploit chains."""
        all_techniques = []
        for category in self.techniques.values():
            all_techniques.extend(category)
        
        novel = []
        for _ in range(num * 5):
            # Random walk through technique graph
            chain = []
            current = random.choice(all_techniques)
            chain.append(current)
            
            for _ in range(random.randint(2, 5)):
                connections = self.weights.get(current, {})
                if connections:
                    # Weighted random selection
                    techniques = list(connections.keys())
                    weights = [connections[t] for t in techniques]
                    total = sum(weights)
                    if total > 0:
                        probs = [w/total for w in weights]
                        current = np.random.choice(techniques, p=probs)
                        if current not in chain:
                            chain.append(current)
            
            if len(chain) >= 2:
                novel.append({
                    'chain': chain,
                    'impact': self._compute_impact(chain),
                    'novelty': self._compute_novelty(chain),
                    'source': 'neural_composer',
                })
        
        novel.sort(key=lambda x: -x['impact'])
        return novel[:num]

    def get_stats(self) -> Dict:
        return {
            'techniques': sum(len(v) for v in self.techniques.values()),
            'connections': sum(len(v) for v in self.weights.values()),
            'success_history': len(self.success_history),
            'failure_history': len(self.failure_history),
        }


import numpy as np
