import json
import os
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from colorama import Fore, Style


class TokenBucket:
    def __init__(self, rate, capacity=1):
        self.rate = max(float(rate), 0.1)
        self.capacity = max(float(capacity), 1.0)
        self.tokens = self.capacity
        self.last = time.monotonic()
        self.lock = threading.Lock()

    def wait_for_token(self):
        while True:
            with self.lock:
                now = time.monotonic()
                elapsed = now - self.last
                self.last = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                missing = (1.0 - self.tokens) / self.rate
            time.sleep(max(missing, 0.01))


def build_session():
    retry = Retry(
        total=3,
        read=3,
        connect=3,
        status=3,
        backoff_factor=0.4,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "User-Agent": "HoneyBadger/0.1",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })
    return session


def normalize_url(url):
    value = url.strip()
    if not value:
        return value
    parsed = urlparse(value)
    if parsed.scheme:
        return value
    return f"https://{value}"


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_output_path(name=None):
    base = os.path.join(os.getcwd(), "output")
    os.makedirs(base, exist_ok=True)
    if not name:
        stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        return os.path.join(base, f"honeybadger_{stamp}.json")
    folder = os.path.dirname(name)
    if not folder:
        return os.path.join(base, name)
    return name


def save_results(data, out_path):
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return out_path


def get_status_label(score):
    if score >= 70:
        return "honeypot"
    if score >= 40:
        return "suspicious"
    return "legit"


def color_text(label):
    if label == "honeypot":
        return f"{Fore.RED}{label}{Style.RESET_ALL}"
    if label == "suspicious":
        return f"{Fore.YELLOW}{label}{Style.RESET_ALL}"
    return f"{Fore.GREEN}{label}{Style.RESET_ALL}"
