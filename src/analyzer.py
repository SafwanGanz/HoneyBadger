from statistics import mean

from .utils import get_status_label


class Analyzer:
    def __init__(self, signatures):
        self.signatures = signatures
        self.weights = signatures.get("weights", {})

    def analyze(self, facts):
        cookie_score, cookie_data = self.cookie_layer(facts)
        comment_score, comment_data = self.comment_layer(facts)
        hidden_score, hidden_data = self.hidden_field_layer(facts)
        endpoint_score, endpoint_data = self.endpoint_layer(facts)
        time_score, time_data = self.timing_layer(facts)
        header_score, header_data = self.header_layer(facts)
        mismatch_score, mismatch_data = self.fingerprint_layer(facts)

        layers = {
            "cookies": cookie_score,
            "html_comments": comment_score,
            "hidden_fields": hidden_score,
            "fake_endpoints": endpoint_score,
            "response_time": time_score,
            "http_headers": header_score,
            "fingerprint_mismatch": mismatch_score,
        }

        score = sum(layers.values())
        score = max(0, min(100, int(round(score))))
        status = get_status_label(score)

        return {
            "url": facts.get("url"),
            "score": score,
            "status": status,
            "layers": layers,
            "signals": {
                "cookies": cookie_data,
                "html_comments": comment_data,
                "hidden_fields": hidden_data,
                "fake_endpoints": endpoint_data,
                "response_time": time_data,
                "http_headers": header_data,
                "fingerprint_mismatch": mismatch_data,
            },
        }

    def cookie_layer(self, facts):
        cookies = [c.lower() for c in facts.get("cookies", [])]
        bad_names = [n.lower() for n in self.signatures.get("cookie_names", [])]
        hits = [c for c in cookies if any(bad in c for bad in bad_names)]

        base = self.weights.get("cookies", 14)
        score = 0
        if hits:
            score = min(base, 6 + len(hits) * 3)

        data = {
            "count": len(cookies),
            "hits": sorted(list(set(hits))),
        }
        return score, data

    def comment_layer(self, facts):
        html_len = max(facts.get("html_len", 0), 1)
        comment_len = facts.get("comment_len", 0)
        density = comment_len / html_len

        base = self.weights.get("html_comments", 14)
        if density >= 0.12:
            score = base
        elif density >= 0.06:
            score = int(base * 0.7)
        elif density >= 0.03:
            score = int(base * 0.4)
        else:
            score = 0

        data = {
            "density": round(density, 4),
            "comment_len": comment_len,
            "html_len": html_len,
        }
        return score, data

    def hidden_field_layer(self, facts):
        count = facts.get("hidden_fields", 0)
        base = self.weights.get("hidden_fields", 14)
        if count >= 8:
            score = base
        elif count >= 4:
            score = int(base * 0.7)
        elif count >= 2:
            score = int(base * 0.4)
        else:
            score = 0

        data = {"count": count}
        return score, data

    def endpoint_layer(self, facts):
        endpoints = facts.get("endpoint_results", {})
        alive = []
        for path, info in endpoints.items():
            code = info.get("status")
            if code and code < 400:
                alive.append(path)

        base = self.weights.get("fake_endpoints", 14)
        if len(alive) >= 4:
            score = base
        elif len(alive) >= 2:
            score = int(base * 0.7)
        elif len(alive) == 1:
            score = int(base * 0.4)
        else:
            score = 0

        data = {
            "alive": alive,
            "checked": len(endpoints),
        }
        return score, data

    def timing_layer(self, facts):
        times = [t for t in facts.get("response_times", []) if t is not None]
        base = self.weights.get("response_time", 14)

        if len(times) < 2:
            return 0, {"spread": 0.0, "avg": round(times[0], 4) if times else None}

        spread = max(times) - min(times)
        avg_time = mean(times)
        if spread >= 2.5:
            score = base
        elif spread >= 1.2:
            score = int(base * 0.7)
        elif spread >= 0.6:
            score = int(base * 0.4)
        else:
            score = 0

        data = {
            "spread": round(spread, 4),
            "avg": round(avg_time, 4),
        }
        return score, data

    def header_layer(self, facts):
        headers = {k.lower(): v for k, v in facts.get("headers", {}).items()}
        suspicious_keys = [h.lower() for h in self.signatures.get("headers_suspicious", [])]
        security_keys = [h.lower() for h in self.signatures.get("security_headers", [])]

        suspicious = [k for k in headers if k in suspicious_keys]
        missing_security = [k for k in security_keys if k not in headers]

        base = self.weights.get("http_headers", 14)
        score = 0
        score += min(8, len(suspicious) * 4)
        if len(missing_security) >= 3:
            score += 6
        elif len(missing_security) >= 1:
            score += 3
        score = min(base, score)

        data = {
            "suspicious": suspicious,
            "missing_security": missing_security,
        }
        return score, data

    def fingerprint_layer(self, facts):
        markers = facts.get("fingerprints", {})
        server = facts.get("headers", {}).get("Server", "").lower()
        base = self.weights.get("fingerprint_mismatch", 16)

        hits = []
        if markers.get("wordpress") and "apache" not in server and "nginx" not in server:
            hits.append("wordpress_server_mismatch")
        if markers.get("drupal") and "nginx" not in server and "apache" not in server:
            hits.append("drupal_server_mismatch")
        if markers.get("joomla") and "apache" not in server and "litespeed" not in server:
            hits.append("joomla_server_mismatch")

        if markers.get("wordpress") and markers.get("drupal"):
            hits.append("mixed_fingerprint")
        if markers.get("wordpress") and markers.get("joomla"):
            hits.append("mixed_fingerprint")
        if markers.get("drupal") and markers.get("joomla"):
            hits.append("mixed_fingerprint")

        hits = sorted(list(set(hits)))
        if len(hits) >= 2:
            score = base
        elif len(hits) == 1:
            score = int(base * 0.6)
        else:
            score = 0

        data = {
            "server": server,
            "hits": hits,
            "markers": markers,
        }
        return score, data
