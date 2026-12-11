# PhishScan

A small Python command-line tool that scores URLs for common phishing warning signs and saves a risk-ranked CSV report. Standard library only, no installs needed.

## What it checks

| Rule | Points |
| --- | --- |
| Not using HTTPS | 1 |
| IP address instead of a domain | 3 |
| Contains `@` (can hide the real site) | 3 |
| URL longer than 75 characters | 1 |
| 4 or more dots in the host (too many subdomains) | 2 |
| 2 or more hyphens in the domain | 1 |
| Uses a URL shortener | 2 |
| Lure words (login, verify, update, secure, account, bank, free, bonus) | 1 each |

Score 5+ = HIGH RISK, 2 to 4 = SUSPICIOUS, under 2 = LOOKS SAFE.

## Run it

```
python phishscan.py urls.txt            # report saved to report.csv
python phishscan.py urls.txt out.csv    # custom report name
```

Example output:

```
[HIGH RISK ] score=7  http://192.168.10.5/login/verify-account
[SUSPICIOUS] score=4  https://bit.ly/free-bonus
[LOOKS SAFE] score=0  https://www.google.com
```

## Ideas for next versions

- Check domain age and known phishing lists
- Unit tests with pytest
- A small Flask API so other apps can call the scanner
