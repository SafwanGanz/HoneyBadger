import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlsplit, urlunsplit

from tqdm import tqdm

from .analyzer import Analyzer
from .utils import TokenBucket, build_session, normalize_url


class Scanner:
    def __init__(self, signatures, threads=10, rate_limit=5, timeout=8):
        self.signatures = signatures
        self.threads = max(int(threads), 1)
        self.rate_limit = max(float(rate_limit), 0.1)
        self.timeout = max(float(timeout), 1.0)
        self.session = build_session()
        self.bucket = TokenBucket(self.rate_limit, capacity=max(2, self.rate_limit))
        self.analyzer = Analyzer(signatures)
        self.endpoints = signatures.get(
            "fake_endpoints",
            ["/admin", "/wp-admin", "/.env", "/backup", "/phpmyadmin"],
        )

    def scan_targets(self, targets):
        if len(targets) == 1:
            return [self.scan_url(targets[0])]

        results = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self.scan_url, url): url for url in targets}
            for future in tqdm(as_completed(futures), total=len(futures), desc="Scanning", unit="url"):
                results.append(future.result())
        return results

    def scan_url(self, raw_url):
        url = normalize_url(raw_url)
        if not url:
            return {
                "url": raw_url,
                "score": 0,
                "status": "legit",
                "error": "That URL is empty, so I could not scan it.",
            }

        main = self.fetch(url)
        if not main["ok"]:
            return {
                "url": url,
                "score": 0,
                "status": "legit",
                "error": f"I could not reach this target: {main['error']}",
            }

        html = main.get("text", "")
        comments = re.findall(r"<!--(.*?)-->", html, flags=re.DOTALL)
        hidden_fields = re.findall(r"type=[\"']hidden[\"']", html, flags=re.IGNORECASE)

        endpoint_data = {}
        response_times = [main.get("time")]
        base = self.base_url(url)
        for path in self.endpoints:
            full = urljoin(base + "/", path.lstrip("/"))
            probe = self.fetch(full)
            endpoint_data[path] = {
                "status": probe.get("status"),
                "ok": probe.get("ok"),
            }
            if probe.get("time") is not None:
                response_times.append(probe.get("time"))

        text_l = html.lower()
        fingerprints = {
            "wordpress": "wp-content" in text_l or "wp-includes" in text_l,
            "drupal": "drupal.settings" in text_l or "drupal-settings-json" in text_l,
            "joomla": "joomla!" in text_l or "/media/system/js/" in text_l,
        }

        facts = {
            "url": url,
            "cookies": list(main.get("cookies", [])),
            "html_len": len(html),
            "comment_len": sum(len(x) for x in comments),
            "hidden_fields": len(hidden_fields),
            "endpoint_results": endpoint_data,
            "response_times": response_times,
            "headers": main.get("headers", {}),
            "fingerprints": fingerprints,
        }
        return self.analyzer.analyze(facts)

    def fetch(self, url):
        self.bucket.wait_for_token()
        start = time.perf_counter()
        try:
            res = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            took = time.perf_counter() - start
            return {
                "ok": True,
                "status": res.status_code,
                "time": took,
                "headers": dict(res.headers),
                "cookies": list(res.cookies.keys()),
                "text": res.text if "text" in res.headers.get("Content-Type", "").lower() else "",
            }
        except Exception as e:
            return {
                "ok": False,
                "status": None,
                "time": None,
                "error": str(e),
            }

    def base_url(self, url):
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, "", "", ""))
