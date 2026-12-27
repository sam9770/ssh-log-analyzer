"""Detect possible SSH brute-force attempts in a Linux auth log."""
import argparse
import re
from collections import Counter, defaultdict

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+) port")


def analyze(lines, threshold=5):
    failures, users, suspicious_logins = Counter(), defaultdict(set), []
    for line in lines:
        if m := FAILED.search(line):
            user, ip = m.groups()
            failures[ip] += 1
            users[ip].add(user)
        elif m := ACCEPTED.search(line):
            user, ip = m.groups()
            if failures[ip] >= threshold:
                suspicious_logins.append((ip, user))
    alerts = [(ip, n, sorted(users[ip])) for ip, n in failures.most_common() if n >= threshold]
    return alerts, suspicious_logins


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("-t", "--threshold", type=int, default=5)
    a = p.parse_args()
    with open(a.logfile, errors="replace") as f:
        alerts, logins = analyze(f, a.threshold)
    for ip, n, names in alerts:
        print(f"[ALERT] {ip}: {n} failed logins, users tried: {', '.join(names)}")
    for ip, user in logins:
        print(f"[CRITICAL] {ip} logged in as '{user}' after repeated failures")
    if not alerts:
        print("No brute-force pattern found.")


if __name__ == "__main__":
    main()
