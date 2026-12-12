import hashlib
import math
from typing import Dict, List, Any, Tuple
from collections import defaultdict
import zlib


class HTTPAnomalyRanker:
    """HTTP Anomaly Rank — scores responses by how unique they are.
    
    Source: PortSwigger Research (James Kettle, 2025)
    
    How it works:
    1. Send many requests (fuzzing, directory brute, parameter testing)
    2. For each response, compute attribute values (status, size, word count, etc.)
    3. Calculate weight for each attribute based on stability
    4. Score each response by how unique its attributes are
    5. Highest scores = most likely to be interesting/vulnerable
    """

    def __init__(self):
        self.responses = []
        self.attribute_stats = defaultdict(lambda: {'values': defaultdict(int), 'total': 0})

    def add_response(self, url: str, status: int, body: str, headers: Dict, response_time: float):
        """Add a response to the analysis."""
        attributes = self._compute_attributes(url, status, body, headers, response_time)
        self.responses.append({
            'url': url,
            'attributes': attributes,
            'status': status,
            'size': len(body),
        })
        
        # Update stats
        for attr_name, attr_value in attributes.items():
            self.attribute_stats[attr_name]['values'][str(attr_value)] += 1
            self.attribute_stats[attr_name]['total'] += 1

    def rank_all(self) -> List[Dict]:
        """Rank all responses by anomaly score."""
        if not self.responses:
            return []
        
        # Calculate weights for each attribute
        weights = self._calculate_weights()
        
        # Score each response
        scored = []
        for resp in self.responses:
            score = self._calculate_anomaly_score(resp['attributes'], weights)
            resp['anomaly_score'] = score
            scored.append(resp)
        
        # Sort by score (highest = most anomalous)
        scored.sort(key=lambda x: -x['anomaly_score'])
        
        return scored

    def _compute_attributes(self, url: str, status: int, body: str, headers: Dict, response_time: float) -> Dict:
        """Compute extractable attributes from a response."""
        body_lower = body.lower()
        words = body.split()
        
        # CRC32 of body for content hashing
        body_crc = zlib.crc32(body.encode('utf-8', errors='replace')) & 0xffffffff
        
        return {
            'status_code': status,
            'body_size': len(body),
            'word_count': len(words),
            'line_count': len(body.split('\n')),
            'body_crc32': body_crc,
            'has_error': int(any(k in body_lower for k in ['error', 'exception', 'traceback', 'stack trace'])),
            'has_redirect': int('redirect' in body_lower or 'location' in str(headers).lower()),
            'has_form': int('<form' in body_lower),
            'has_script': int('<script' in body_lower),
            'has_api': int('/api/' in body_lower),
            'has_admin': int('admin' in body_lower),
            'header_count': len(headers),
            'has_server': int('server' in {k.lower(): v for k, v in headers.items()}),
            'response_time_ms': int(response_time * 1000),
            'has_json': int(body.strip().startswith('{') or body.strip().startswith('[')),
            'url_depth': len([p for p in urlparse(url).path.split('/') if p]),
            'has_query': int(bool(urlparse(url).query)),
        }

    def _calculate_weights(self) -> Dict[str, float]:
        """Calculate weight for each attribute based on stability."""
        weights = {}
        
        for attr_name, stats in self.attribute_stats.items():
            total = stats['total']
            if total == 0:
                weights[attr_name] = 0
                continue
            
            # Calculate entropy of attribute values
            entropy = 0
            for value, count in stats['values'].items():
                p = count / total
                if p > 0:
                    entropy -= p * math.log2(p)
            
            # Normalize entropy (0-1)
            max_entropy = math.log2(total) if total > 1 else 1
            normalized_entropy = entropy / max_entropy if max_entropy > 0 else 0
            
            # Weight = inverse of stability (more stable = lower weight)
            # Attributes that vary a lot are less useful for anomaly detection
            # Attributes that are usually the same but sometimes different = high weight
            unique_ratio = len(stats['values']) / total
            
            # Ideal: low unique_ratio (usually same) = high weight
            # High unique_ratio (always different) = low weight
            weights[attr_name] = max(0, 1 - unique_ratio)
        
        return weights

    def _calculate_anomaly_score(self, attributes: Dict, weights: Dict) -> float:
        """Calculate anomaly score for a single response."""
        score = 0
        
        for attr_name, attr_value in attributes.items():
            weight = weights.get(attr_name, 0)
            if weight == 0:
                continue
            
            stats = self.attribute_stats[attr_name]
            total = stats['total']
            if total == 0:
                continue
            
            # How rare is this attribute value?
            value_count = stats['values'].get(str(attr_value), 0)
            rarity = 1 - (value_count / total) if total > 0 else 0
            
            # Score += weight * rarity
            score += weight * rarity
        
        return score

    def get_top_anomalies(self, n: int = 10) -> List[Dict]:
        """Get top N most anomalous responses."""
        ranked = self.rank_all()
        return ranked[:n]

    def get_stats(self) -> Dict:
        return {
            'total_responses': len(self.responses),
            'attributes_tracked': len(self.attribute_stats),
        }


# Import for urlparse
from urllib.parse import urlparse
