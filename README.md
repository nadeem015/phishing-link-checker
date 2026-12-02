# 🔐 Phishing Link Checker

A Python-based cybersecurity tool that analyzes URLs and identifies potentially suspicious or phishing links using multiple security rules and risk scoring.

## Features

- HTTPS security check
- IP address detection
- Suspicious keyword detection
- Look-alike domain detection
- URL length analysis
- Excessive hyphen detection
- Subdomain analysis
- `@` symbol detection
- URL encoding detection
- Suspicious TLD detection
- Domain complexity analysis
- Risk score calculation
- SAFE / CAUTION / SUSPICIOUS / HIGH RISK classification
- CSV scan history

## Technologies Used

- Python 3
- Standard Python libraries
- `urllib.parse`
- `ipaddress`
- `re`
- `csv`
- `datetime`

## How It Works

The tool analyzes different characteristics of a URL and assigns risk points when suspicious patterns are detected.

The final risk level is determined from the accumulated score.

```text
URL
 ↓
URL Validation
 ↓
Security Checks
 ↓
Risk Scoring
 ↓
Verdict
 ↓
CSV Report
```

## Example

```text
Enter a URL to scan: http://example.com/login

[!] HTTPS: URL does not use HTTPS
[!] Suspicious Words: login

Risk Score: 2
Verdict: CAUTION
```

## How to Run

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/phishing-link-checker.git
```

Move into the project directory:

```bash
cd phishing-link-checker
```

Run the program:

```bash
python phishing_checker.py
```

## Important Note

This tool is intended for educational and cybersecurity learning purposes. A URL classified as SAFE is not guaranteed to be completely safe. Real-world phishing detection systems use additional sources such as domain reputation, DNS information, threat intelligence, and machine-learning models.

## Future Improvements

- GUI interface
- Machine-learning based detection
- Domain reputation API integration
- QR-code URL scanning
- Web-based dashboard
- Advanced URL feature extraction
- PDF security reports

## Author

M. A. Nadeem Ahmed
