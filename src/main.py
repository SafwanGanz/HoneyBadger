import argparse
import os
import sys

from colorama import init

from .scanner import Scanner
from .utils import color_text, load_json, resolve_output_path, save_results


def build_parser():
    parser = argparse.ArgumentParser(prog="HoneyBadger", description="Detect likely web honeypots with layered checks")
    parser.add_argument("url", nargs="?", help="Single URL to scan")
    parser.add_argument("--batch", help="Path to a text file with one target URL per line")
    parser.add_argument("--threads", type=int, default=10, help="Number of scanning threads for batch mode")
    parser.add_argument("--rate", type=float, default=5.0, help="Requests per second across scans")
    parser.add_argument("--timeout", type=float, default=8.0, help="Request timeout in seconds")
    parser.add_argument("--output", help="Output file name or path")
    return parser


def load_targets(args):
    if args.url and args.batch:
        raise ValueError("Use either a single URL or --batch, not both.")
    if not args.url and not args.batch:
        raise ValueError("Give me a URL or a --batch file so I have something to scan.")

    if args.url:
        return [args.url]

    if not os.path.exists(args.batch):
        raise ValueError(f"I could not find that batch file: {args.batch}")

    targets = []
    with open(args.batch, "r", encoding="utf-8") as f:
        for line in f:
            value = line.strip()
            if value:
                targets.append(value)

    if not targets:
        raise ValueError("That batch file is empty. Add at least one URL.")
    return targets


def print_results(results):
    print("")
    for item in results:
        if item.get("error"):
            print(f"{item['url']} -> {item['error']}")
            continue
        status = color_text(item["status"])
        print(f"{item['url']} | score={item['score']} | {status}")

    honeypot = sum(1 for x in results if x.get("status") == "honeypot")
    suspicious = sum(1 for x in results if x.get("status") == "suspicious")
    legit = sum(1 for x in results if x.get("status") == "legit")

    print("")
    print(f"Total: {len(results)}")
    print(f"Honeypot: {honeypot}")
    print(f"Suspicious: {suspicious}")
    print(f"Legit: {legit}")


def main():
    init(autoreset=True)
    parser = build_parser()
    args = parser.parse_args()

    try:
        targets = load_targets(args)
    except ValueError as e:
        print(str(e))
        sys.exit(2)

    root = os.path.dirname(os.path.dirname(__file__))
    sig_path = os.path.join(root, "data", "signatures.json")
    signatures = load_json(sig_path)

    scanner = Scanner(
        signatures=signatures,
        threads=args.threads,
        rate_limit=args.rate,
        timeout=args.timeout,
    )

    results = scanner.scan_targets(targets)
    print_results(results)

    out_path = resolve_output_path(args.output)
    save_results(results, out_path)
    print("")
    print(f"Saved results to {out_path}")


if __name__ == "__main__":
    main()
