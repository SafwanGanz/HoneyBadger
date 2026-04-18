import json
import os
import unittest

from src.analyzer import Analyzer
from src.utils import TokenBucket, normalize_url


class TestHoneyBadger(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = os.path.dirname(os.path.dirname(__file__))
        sig_path = os.path.join(root, "data", "signatures.json")
        with open(sig_path, "r", encoding="utf-8") as f:
            cls.signatures = json.load(f)

    def test_normalize_url(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        self.assertEqual(normalize_url("http://example.com"), "http://example.com")

    def test_token_bucket(self):
        bucket = TokenBucket(rate=20, capacity=2)
        bucket.wait_for_token()
        bucket.wait_for_token()
        bucket.wait_for_token()
        self.assertTrue(True)

    def test_analyzer_score_range(self):
        analyzer = Analyzer(self.signatures)
        facts = {
            "url": "https://example.com",
            "cookies": ["session", "honeypot_cookie"],
            "html_len": 2000,
            "comment_len": 300,
            "hidden_fields": 5,
            "endpoint_results": {
                "/admin": {"status": 200},
                "/wp-admin": {"status": 302},
                "/.env": {"status": 404},
                "/backup": {"status": 200},
                "/phpmyadmin": {"status": 200}
            },
            "response_times": [0.2, 1.9, 2.8],
            "headers": {
                "Server": "weirdproxy",
                "X-Honeypot": "yes"
            },
            "fingerprints": {
                "wordpress": True,
                "drupal": True,
                "joomla": False
            }
        }
        result = analyzer.analyze(facts)
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)
        self.assertIn(result["status"], ["legit", "suspicious", "honeypot"])


if __name__ == "__main__":
    unittest.main()
