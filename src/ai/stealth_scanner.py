import random
import time
import requests
from typing import Dict, List, Any


class StealthScanner:
    """Stealth Mode — scan without being detected.
    
    Techniques:
    - Random User-Agent rotation
    - Request timing randomization
    - Header spoofing
    - Traffic pattern normalization
    - WAF evasion
    """

    USER_AGENTS = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0',
        'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
        'Mozilla/5.0 (iPad; CPU OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
        'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36',
    ]

    ACCEPT_LANGUAGES = [
        'en-US,en;q=0.9',
        'en-GB,en;q=0.9',
        'id-ID,id;q=0.9,en;q=0.8',
        'ja-JP,ja;q=0.9',
        'de-DE,de;q=0.9',
        'fr-FR,fr;q=0.9',
        'es-ES,es;q=0.9',
        'pt-BR,pt;q=0.9',
    ]

    def __init__(self, min_delay=0.5, max_delay=3.0):
        self.min_delay = min_delay
        self.max_delay = max_delay
        self.request_count = 0

    def create_session(self) -> requests.Session:
        """Create a stealth session with random headers."""
        session = requests.Session()
        session.headers.update({
            'User-Agent': random.choice(self.USER_AGENTS),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': random.choice(self.ACCEPT_LANGUAGES),
            'Accept-Encoding': 'gzip, deflate, br',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
            'Cache-Control': 'max-age=0',
        })
        return session

    def stealth_request(self, session: requests.Session, url: str, **kwargs) -> requests.Response:
        """Make a stealth request with timing randomization."""
        # Random delay
        delay = random.uniform(self.min_delay, self.max_delay)
        time.sleep(delay)
        
        # Rotate User-Agent occasionally
        self.request_count += 1
        if self.request_count % 10 == 0:
            session.headers['User-Agent'] = random.choice(self.USER_AGENTS)
        
        # Add random headers occasionally
        if random.random() < 0.3:
            session.headers['X-Forwarded-For'] = f'{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,255)}'
        
        if random.random() < 0.2:
            session.headers['Referer'] = random.choice([
                'https://www.google.com/',
                'https://www.bing.com/',
                'https://duckduckgo.com/',
                url,
            ])
        
        # Make request
        kwargs.setdefault('timeout', 15)
        resp = session.get(url, **kwargs)
        
        return resp

    def scan_stealth(self, urls: List[str]) -> List[Dict]:
        """Scan multiple URLs in stealth mode."""
        session = self.create_session()
        results = []
        
        for url in urls:
            try:
                resp = self.stealth_request(session, url)
                results.append({
                    'url': url,
                    'status': resp.status_code,
                    'size': len(resp.text),
                    'headers': dict(resp.headers),
                    'body': resp.text[:10000],
                })
            except Exception as e:
                results.append({'url': url, 'error': str(e)})
        
        return results

    def get_stats(self) -> Dict:
        return {
            'requests_made': self.request_count,
            'min_delay': self.min_delay,
            'max_delay': self.max_delay,
        }
