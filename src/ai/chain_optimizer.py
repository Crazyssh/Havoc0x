import json
import os
from typing import Dict, List, Any, Tuple
from collections import defaultdict
import heapq


class ChainOptimizer:
    """Exploit Chain Optimizer — finds the FASTEST path to maximum impact.
    
    Like GPS navigation for hacking:
    - Nodes = System states (unauthenticated, authenticated, admin, RCE)
    - Edges = Vulnerabilities that transition between states
    - Weight = Difficulty/time to exploit
    - Goal = Maximum impact in minimum steps
    
    Uses Dijkstra's algorithm to find optimal attack path.
    """

    def __init__(self):
        # State graph
        self.states = {
            'unauthenticated': 0,
            'authenticated': 1,
            'user_access': 2,
            'admin_access': 3,
            'database_access': 4,
            'file_read': 5,
            'rce': 6,
            'full_compromise': 7,
        }
        
        # Vulnerability transitions (edges)
        self.transitions = [
            # From unauthenticated
            ('unauthenticated', 'authenticated', 'sqli_auth_bypass', 1),
            ('unauthenticated', 'authenticated', 'default_credentials', 1),
            ('unauthenticated', 'authenticated', 'jwt_none', 1),
            ('unauthenticated', 'user_access', 'idor', 2),
            ('unauthenticated', 'admin_access', 'cookie_manipulation', 2),
            ('unauthenticated', 'database_access', 'sqli', 2),
            ('unauthenticated', 'rce', 'ssti', 3),
            ('unauthenticated', 'rce', 'file_upload', 2),
            ('unauthenticated', 'rce', 'deserialization', 3),
            
            # From authenticated
            ('authenticated', 'admin_access', 'privilege_escalation', 2),
            ('authenticated', 'database_access', 'sqli', 2),
            ('authenticated', 'rce', 'ssti', 3),
            ('authenticated', 'file_read', 'path_traversal', 2),
            ('authenticated', 'user_access', 'idor', 1),
            
            # From admin
            ('admin_access', 'rce', 'file_upload', 1),
            ('admin_access', 'database_access', 'sqli', 1),
            ('admin_access', 'full_compromise', 'rce', 2),
            
            # From database
            ('database_access', 'rce', 'udf_rce', 2),
            ('database_access', 'file_read', 'load_file', 1),
            ('database_access', 'full_compromise', 'credential_theft', 1),
            
            # From RCE
            ('rce', 'full_compromise', 'reverse_shell', 1),
            ('rce', 'full_compromise', 'lateral_movement', 2),
        ]

    def find_optimal_chain(self, available_vulns: List[str], 
                           start_state: str = 'unauthenticated',
                           goal_state: str = 'full_compromise') -> Dict:
        """Find the optimal exploit chain using Dijkstra's algorithm."""
        
        # Build adjacency list
        graph = defaultdict(list)
        for src, dst, vuln, weight in self.transitions:
            if vuln in available_vulns or not available_vulns:
                graph[src].append((dst, weight, vuln))
        
        # Dijkstra's algorithm
        distances = {state: float('inf') for state in self.states}
        distances[start_state] = 0
        previous = {}
        pq = [(0, start_state)]
        
        while pq:
            dist, current = heapq.heappop(pq)
            
            if current == goal_state:
                break
            
            if dist > distances[current]:
                continue
            
            for neighbor, weight, vuln in graph[current]:
                new_dist = dist + weight
                if new_dist < distances[neighbor]:
                    distances[neighbor] = new_dist
                    previous[neighbor] = (current, vuln)
                    heapq.heappush(pq, (new_dist, neighbor))
        
        # Reconstruct path
        if distances[goal_state] == float('inf'):
            return {'found': False, 'message': 'No path found'}
        
        path = []
        current = goal_state
        while current != start_state:
            prev_state, vuln = previous[current]
            path.append({
                'from': prev_state,
                'to': current,
                'vulnerability': vuln,
            })
            current = prev_state
        path.reverse()
        
        return {
            'found': True,
            'path': path,
            'steps': len(path),
            'total_difficulty': distances[goal_state],
            'start': start_state,
            'goal': goal_state,
        }

    def find_all_chains(self, available_vulns: List[str], 
                        max_depth: int = 5) -> List[Dict]:
        """Find all possible exploit chains up to max depth."""
        chains = []
        
        def dfs(current, path, depth):
            if depth > max_depth:
                return
            
            for src, dst, vuln, weight in self.transitions:
                if src == current and vuln in available_vulns:
                    new_path = path + [{'from': src, 'to': dst, 'vulnerability': vuln}]
                    chains.append({
                        'path': new_path,
                        'steps': len(new_path),
                        'final_state': dst,
                    })
                    dfs(dst, new_path, depth + 1)
        
        dfs('unauthenticated', [], 0)
        
        # Sort by final state importance
        state_importance = {s: i for i, s in enumerate(self.states.keys())}
        chains.sort(key=lambda x: -state_importance.get(x['final_state'], 0))
        
        return chains[:20]

    def suggest_next_exploit(self, current_state: str, 
                              available_vulns: List[str]) -> List[Dict]:
        """Suggest the next exploit to try based on current state."""
        suggestions = []
        
        for src, dst, vuln, weight in self.transitions:
            if src == current_state and vuln in available_vulns:
                suggestions.append({
                    'vulnerability': vuln,
                    'next_state': dst,
                    'difficulty': weight,
                    'priority': 'HIGH' if weight <= 2 else 'MEDIUM',
                })
        
        suggestions.sort(key=lambda x: x['difficulty'])
        return suggestions

    def get_stats(self) -> Dict:
        return {
            'states': len(self.states),
            'transitions': len(self.transitions),
        }
