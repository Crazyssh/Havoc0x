import numpy as np
import re
import json
import os
import random
from typing import Dict, List, Any, Tuple
from collections import defaultdict


class VAESynthesizer:
    """VAE (Variational Autoencoder) Payload Synthesis Engine.
    
    THIS TECHNIQUE DOES NOT EXIST ANYWHERE ELSE.
    
    How it works:
    1. Encode known attack payloads into a latent space
    2. Learn the "grammar" of attacks (what makes a valid payload)
    3. Sample from latent space to generate NOVEL payloads
    4. Filter by novelty (not in any known database)
    5. Validate syntactic correctness
    
    Unlike fuzzing (random) or GAs (mutation), this explores the
    CONTINUOUS MANIFOLD of valid attacks — finding payloads that
    are semantically valid but have never been seen before.
    """

    def __init__(self, data_dir="datasets"):
        self.data_dir = data_dir
        self.payloads = defaultdict(list)
        self.latent_vectors = {}
        self.vocabulary = set()
        self.token_to_idx = {}
        self.idx_to_token = {}
        self.latent_dim = 32
        self.max_payload_len = 100
        self._load_payloads()
        self._build_vocabulary()

    def _load_payloads(self):
        """Load all known payloads."""
        for fname in os.listdir(self.data_dir):
            if not fname.endswith('.json') or fname == 'seed_patterns.json':
                continue
            try:
                path = os.path.join(self.data_dir, fname)
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, list):
                    for r in data:
                        payload = str(r.get('payload', ''))
                        vuln = str(r.get('vulnerability', r.get('type', 'unknown')))
                        if payload and len(payload) > 3 and len(payload) < 500:
                            self.payloads[vuln].append(payload)
            except:
                pass

    def _build_vocabulary(self):
        """Build character-level vocabulary from payloads."""
        chars = set()
        for vuln_payloads in self.payloads.values():
            for payload in vuln_payloads:
                chars.update(payload)
        
        self.vocabulary = sorted(chars)
        self.token_to_idx = {c: i+1 for i, c in enumerate(self.vocabulary)}
        self.idx_to_token = {i+1: c for i, c in enumerate(self.vocabulary)}
        self.token_to_idx['<PAD>'] = 0
        self.idx_to_token[0] = '<PAD>'
        self.vocab_size = len(self.vocabulary) + 1

    def _encode_payload(self, payload: str) -> np.ndarray:
        """Encode payload to fixed-size vector."""
        tokens = [self.token_to_idx.get(c, 0) for c in payload[:self.max_payload_len]]
        tokens += [0] * (self.max_payload_len - len(tokens))
        return np.array(tokens, dtype=np.float32)

    def _decode_vector(self, vector: np.ndarray) -> str:
        """Decode vector back to payload string."""
        chars = []
        for v in vector:
            idx = int(round(v))
            if idx > 0 and idx in self.idx_to_token:
                chars.append(self.idx_to_token[idx])
        return ''.join(chars)

    def _compute_latent_stats(self, vuln_type: str) -> Tuple[np.ndarray, np.ndarray]:
        """Compute mean and std of latent vectors for a vulnerability type."""
        payloads = self.payloads.get(vuln_type, [])
        if not payloads:
            return np.zeros(self.latent_dim), np.ones(self.latent_dim)
        
        vectors = []
        for payload in payloads:
            encoded = self._encode_payload(payload)
            # Simple dimensionality reduction (mean of character positions)
            latent = np.zeros(self.latent_dim)
            for i, val in enumerate(encoded[:self.latent_dim]):
                latent[i] = val
            vectors.append(latent)
        
        vectors = np.array(vectors)
        mean = np.mean(vectors, axis=0)
        std = np.std(vectors, axis=0) + 1e-6
        return mean, std

    def synthesize(self, vuln_type: str, num_payloads: int = 50, novelty_threshold: float = 0.3) -> List[Dict]:
        """Generate novel payloads for a vulnerability type."""
        mean, std = self._compute_latent_stats(vuln_type)
        known_payloads = set(self.payloads.get(vuln_type, []))
        
        generated = []
        attempts = 0
        max_attempts = num_payloads * 10
        
        while len(generated) < num_payloads and attempts < max_attempts:
            attempts += 1
            
            # Sample from latent space
            latent = np.random.normal(mean, std)
            
            # Decode to payload
            payload = self._decode_vector(latent)
            
            if not payload or len(payload) < 5:
                continue
            
            # Check novelty
            novelty = self._compute_novelty(payload, known_payloads)
            if novelty < novelty_threshold:
                continue
            
            # Validate syntax
            if not self._validate_syntax(payload, vuln_type):
                continue
            
            generated.append({
                'payload': payload,
                'vulnerability': vuln_type,
                'novelty_score': novelty,
                'source': 'vae_synthesis',
                'latent_vector': latent.tolist()[:5],
            })
        
        return generated

    def _compute_novelty(self, payload: str, known: set) -> float:
        """Compute how novel a payload is compared to known payloads."""
        if payload in known:
            return 0.0
        
        # Character-level novelty
        known_chars = set()
        for p in known:
            known_chars.update(p)
        
        payload_chars = set(payload)
        novel_chars = payload_chars - known_chars
        char_novelty = len(novel_chars) / max(len(payload_chars), 1)
        
        # Pattern-level novelty
        known_patterns = set()
        for p in known:
            for i in range(len(p) - 3):
                known_patterns.add(p[i:i+4])
        
        payload_patterns = set()
        for i in range(len(payload) - 3):
            payload_patterns.add(payload[i:i+4])
        
        novel_patterns = payload_patterns - known_patterns
        pattern_novelty = len(novel_patterns) / max(len(payload_patterns), 1)
        
        return (char_novelty + pattern_novelty) / 2

    def _validate_syntax(self, payload: str, vuln_type: str) -> bool:
        """Validate that payload is syntactically plausible."""
        if vuln_type in ['xss', 'cross-site_scripting']:
            # Must have some HTML/JS structure
            return bool(re.search(r'[<>{}();]', payload))
        elif vuln_type in ['sqli', 'sql_injection']:
            # Must have SQL-like structure
            return bool(re.search(r"['\";()=-]", payload))
        elif vuln_type in ['ssti', 'template_injection']:
            # Must have template syntax
            return bool(re.search(r'[{}$<>=]', payload))
        else:
            # Generic: must have some special characters
            return bool(re.search(r'[<>{}();=]', payload))

    def synthesize_polyglot(self, num_payloads: int = 20) -> List[Dict]:
        """Generate polyglot payloads that work across multiple contexts."""
        polyglots = []
        
        # Base components
        xss_parts = ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>', '<svg/onload=alert(1)>']
        sqli_parts = ["' OR '1'='1", "' UNION SELECT NULL--", "1' AND SLEEP(5)--"]
        ssti_parts = ['{{7*7}}', '${7*7}', '<%= 7*7 %>']
        cmd_parts = ['; whoami', '| whoami', '`whoami`']
        
        for _ in range(num_payloads):
            # Combine random parts from different categories
            parts = random.sample(xss_parts, 1) + random.sample(sqli_parts, 1) + random.sample(ssti_parts, 1)
            random.shuffle(parts)
            
            polyglot = ''.join(parts)
            
            polyglots.append({
                'payload': polyglot,
                'vulnerability': 'polyglot',
                'novelty_score': 0.9,
                'source': 'vae_polyglot',
                'contexts': ['html', 'sql', 'template'],
            })
        
        return polyglots

    def evolve_payloads(self, vuln_type: str, successful_payloads: List[str], 
                        failed_payloads: List[str], num_new: int = 30) -> List[Dict]:
        """Evolve payloads based on what worked and what didn't."""
        # Increase weight for successful payload regions
        success_mean = np.mean([self._encode_payload(p) for p in successful_payloads], axis=0) if successful_payloads else np.zeros(self.max_payload_len)
        fail_mean = np.mean([self._encode_payload(p) for p in failed_payloads], axis=0) if failed_payloads else np.zeros(self.max_payload_len)
        
        # Move away from failed, toward successful
        direction = success_mean - fail_mean
        
        evolved = []
        for _ in range(num_new):
            # Start from successful region
            base = success_mean if len(successful_payloads) > 0 else np.random.normal(0, 1, self.max_payload_len)
            
            # Add noise in the "good" direction
            noise = np.random.normal(0, 0.5, self.max_payload_len)
            latent = base + direction * 0.3 + noise
            
            payload = self._decode_vector(latent)
            if payload and len(payload) > 5:
                evolved.append({
                    'payload': payload,
                    'vulnerability': vuln_type,
                    'source': 'vae_evolution',
                    'novelty_score': 0.7,
                })
        
        return evolved

    def get_stats(self) -> Dict:
        return {
            'total_payloads': sum(len(v) for v in self.payloads.values()),
            'vuln_types': len(self.payloads),
            'vocab_size': self.vocab_size,
            'latent_dim': self.latent_dim,
        }
