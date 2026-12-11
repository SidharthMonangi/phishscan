"""PhishScan: score URLs for common phishing warning signs and save a CSV report."""

import csv
import re
import sys
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "verify", "update", "secure", "account", "bank", "free", "bonus"]
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd"]


class URLChecker:
    """Checks one URL against a set of simple phishing rules."""

    def __init__(self, url):
        self.url = url.strip()
        self.parsed = urlparse(self.url)
        self.host = self.parsed.netloc.lower()
        self.reasons = []      # why the URL looks suspicious
        self.score = 0         # higher = more suspicious

    def flag(self, points, reason):
        self.score += points
        self.reasons.append(reason)

    def check(self):
        if self.parsed.scheme != "https":
            self.flag(1, "not using HTTPS")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d+)?", self.host):
            self.flag(3, "uses an IP address instead of a domain")
        if "@" in self.url:
            self.flag(3, "contains '@' (can hide the real site)")
        if len(self.url) > 75:
            self.flag(1, "very long URL")
        if self.host.count(".") >= 4:
            self.flag(2, "too many subdomains")
        if self.host.count("-") >= 2:
            self.flag(1, "many hyphens in domain")
        if any(s in self.host for s in SHORTENERS):
            self.flag(2, "uses a URL shortener")
        found = [w for w in SUSPICIOUS_WORDS if w in self.url.lower()]
        if found:
            self.flag(len(found), "suspicious words: " + ", ".join(found))
        return self

    def verdict(self):
        if self.score >= 5:
            return "HIGH RISK"
        if self.score >= 2:
            return "SUSPICIOUS"
        return "LOOKS SAFE"


def read_urls(path):
    """Read one URL per line, skipping blank lines."""
    with open(path) as f:
        return [line.strip() for line in f if line.strip()]


def write_report(results, path):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "score", "verdict", "reasons"])
        for r in results:
            writer.writerow([r.url, r.score, r.verdict(), "; ".join(r.reasons)])


def main():
    if len(sys.argv) < 2:
        print("Usage: python phishscan.py urls.txt [report.csv]")
        return
    in_file = sys.argv[1]
    out_file = sys.argv[2] if len(sys.argv) > 2 else "report.csv"

    try:
        urls = read_urls(in_file)
    except FileNotFoundError:
        print("File not found:", in_file)
        return

    results = [URLChecker(u).check() for u in urls]
    results.sort(key=lambda r: r.score, reverse=True)

    for r in results:
        print(f"[{r.verdict():<10}] score={r.score:<2} {r.url}")
    write_report(results, out_file)
    print(f"\nScanned {len(results)} URLs. Report saved to {out_file}")


if __name__ == "__main__":
    main()
