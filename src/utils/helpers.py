import os
import json
import hashlib
import time
import re
import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def setup_logging(level="INFO", log_file=None):
    fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    handlers = [logging.StreamHandler()]
    if log_file:
        os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO),
                        format=fmt, handlers=handlers)


def safe_request(url, method="GET", timeout=10, **kwargs):
    import requests
    try:
        resp = requests.request(method, url, timeout=timeout, **kwargs)
        return True, resp
    except requests.exceptions.Timeout:
        return False, "Request timed out"
    except requests.exceptions.ConnectionError:
        return False, "Connection error"
    except Exception as e:
        return False, str(e)


def normalize_url(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


def get_domain(url):
    parsed = urlparse(url)
    return parsed.netloc


def is_same_domain(url1, url2):
    return get_domain(url1) == get_domain(url2)


def hash_content(content):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def format_severity(level):
    labels = {0: "SECURE", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
    colors = {0: "\033[92m", 1: "\033[94m", 2: "\033[93m", 3: "\033[91m", 4: "\033[95m"}
    reset = "\033[0m"
    label = labels.get(level, "UNKNOWN")
    color = colors.get(level, "")
    return f"{color}{label}{reset}"


def format_confidence(score):
    return f"{score * 100:.1f}%"


def save_json(data, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)
    return path


def truncate_text(text, max_len=200):
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def extract_domain_age(creation_date):
    if not creation_date:
        return 0
    try:
        if isinstance(creation_date, str):
            from datetime import datetime
            for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    creation_date = datetime.strptime(creation_date, fmt)
                    break
                except ValueError:
                    continue
        if hasattr(creation_date, "timestamp"):
            days = (time.time() - creation_date.timestamp()) / 86400
            return max(0, int(days))
    except Exception:
        pass
    return 0
