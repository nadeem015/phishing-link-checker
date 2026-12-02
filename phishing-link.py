import re
import csv
import os
import ipaddress
from urllib.parse import urlparse
from datetime import datetime


# ==========================================================
# COLORS
# ==========================================================

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
WHITE = "\033[97m"
RESET = "\033[0m"


# ==========================================================
# CONFIGURATION
# ==========================================================

SUSPICIOUS_WORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "password",
    "urgent",
    "bonus",
    "reward",
    "winner",
    "payment",
    "confirm",
    "bank",
]

LOOK_ALIKE_PATTERNS = [
    "g00gle",
    "faceb00k",
    "micr0soft",
    "paytm-secure",
    "amaz0n",
    "paypa1",
    "netfl1x",
]

SUSPICIOUS_TLDS = [
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".mov",
    ".work",
    ".country",
]


# ==========================================================
# DISPLAY FUNCTIONS
# ==========================================================

def print_banner():
    print()
    print(CYAN + "=" * 60 + RESET)
    print(CYAN + "              PHISHING LINK CHECKER" + RESET)
    print(CYAN + "=" * 60 + RESET)
    print("A Python-based URL security analysis tool")
    print(CYAN + "=" * 60 + RESET)
    print()


def print_section(title):
    print()
    print(CYAN + "-" * 60 + RESET)
    print(CYAN + title + RESET)
    print(CYAN + "-" * 60 + RESET)


# ==========================================================
# URL VALIDATION
# ==========================================================

def prepare_url(url):
    """
    Adds https:// if the user does not provide a scheme.
    """

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


def is_valid_url(url):
    """
    Checks whether the URL contains a valid hostname.
    """

    try:
        parsed = urlparse(url)

        if parsed.hostname:
            return True

        return False

    except Exception:
        return False


# ==========================================================
# HTTPS CHECK
# ==========================================================

def check_https(url):
    if url.lower().startswith("https://"):
        return {
            "name": "HTTPS",
            "points": 0,
            "severity": "SAFE",
            "message": "Secure HTTPS connection detected"
        }

    return {
        "name": "HTTPS",
        "points": 1,
        "severity": "MEDIUM",
        "message": "URL does not use HTTPS"
    }


# ==========================================================
# IP ADDRESS CHECK
# ==========================================================

def check_ip_address(hostname):

    try:
        ipaddress.ip_address(hostname)

        return {
            "name": "IP Address",
            "points": 2,
            "severity": "HIGH",
            "message": "URL uses an IP address instead of a domain name"
        }

    except ValueError:

        return {
            "name": "IP Address",
            "points": 0,
            "severity": "SAFE",
            "message": "Normal domain name detected"
        }


# ==========================================================
# SUSPICIOUS WORD CHECK
# ==========================================================

def check_suspicious_words(url):

    found_words = []

    url_lower = url.lower()

    for word in SUSPICIOUS_WORDS:

        if word in url_lower:
            found_words.append(word)

    if found_words:

        return {
            "name": "Suspicious Words",
            "points": min(len(found_words), 2),
            "severity": "MEDIUM",
            "message": "Suspicious keywords detected: "
                       + ", ".join(found_words)
        }

    return {
        "name": "Suspicious Words",
        "points": 0,
        "severity": "SAFE",
        "message": "No suspicious keywords detected"
    }


# ==========================================================
# LOOK-ALIKE DOMAIN CHECK
# ==========================================================

def check_look_alike_domain(url):

    url_lower = url.lower()

    found_patterns = []

    for pattern in LOOK_ALIKE_PATTERNS:

        if pattern in url_lower:
            found_patterns.append(pattern)

    if found_patterns:

        return {
            "name": "Look-Alike Domain",
            "points": 2,
            "severity": "HIGH",
            "message": "Possible brand impersonation detected: "
                       + ", ".join(found_patterns)
        }

    return {
        "name": "Look-Alike Domain",
        "points": 0,
        "severity": "SAFE",
        "message": "No known look-alike patterns detected"
    }


# ==========================================================
# URL LENGTH CHECK
# ==========================================================

def check_url_length(url):

    length = len(url)

    if length > 150:

        return {
            "name": "URL Length",
            "points": 2,
            "severity": "HIGH",
            "message": f"Very long URL detected ({length} characters)"
        }

    elif length > 75:

        return {
            "name": "URL Length",
            "points": 1,
            "severity": "LOW",
            "message": f"Long URL detected ({length} characters)"
        }

    return {
        "name": "URL Length",
        "points": 0,
        "severity": "SAFE",
        "message": f"Normal URL length ({length} characters)"
    }


# ==========================================================
# HYPHEN CHECK
# ==========================================================

def check_hyphens(hostname):

    count = hostname.count("-")

    if count >= 4:

        return {
            "name": "Hyphens",
            "points": 1,
            "severity": "MEDIUM",
            "message": f"Excessive hyphens detected ({count})"
        }

    return {
        "name": "Hyphens",
        "points": 0,
        "severity": "SAFE",
        "message": f"Normal hyphen usage ({count})"
    }


# ==========================================================
# SUBDOMAIN CHECK
# ==========================================================

def check_subdomains(hostname):

    parts = hostname.split(".")

    # Example:
    # login.security.example.com
    #
    # login
    # security
    # example
    # com

    subdomain_count = max(0, len(parts) - 2)

    if subdomain_count >= 3:

        return {
            "name": "Subdomains",
            "points": 1,
            "severity": "MEDIUM",
            "message": f"Multiple subdomains detected ({subdomain_count})"
        }

    return {
        "name": "Subdomains",
        "points": 0,
        "severity": "SAFE",
        "message": f"Normal subdomain count ({subdomain_count})"
    }


# ==========================================================
# @ SYMBOL CHECK
# ==========================================================

def check_at_symbol(url):

    if "@" in url:

        return {
            "name": "@ Symbol",
            "points": 2,
            "severity": "HIGH",
            "message": "@ symbol detected in URL"
        }

    return {
        "name": "@ Symbol",
        "points": 0,
        "severity": "SAFE",
        "message": "No @ symbol detected"
    }


# ==========================================================
# URL ENCODING CHECK
# ==========================================================

def check_url_encoding(url):

    encoded_parts = re.findall(r"%[0-9A-Fa-f]{2}", url)

    if len(encoded_parts) >= 4:

        return {
            "name": "URL Encoding",
            "points": 1,
            "severity": "MEDIUM",
            "message": "Heavy URL encoding detected"
        }

    return {
        "name": "URL Encoding",
        "points": 0,
        "severity": "SAFE",
        "message": "Normal URL encoding"
    }


# ==========================================================
# TLD CHECK
# ==========================================================

def check_tld(hostname):

    hostname_lower = hostname.lower()

    for tld in SUSPICIOUS_TLDS:

        if hostname_lower.endswith(tld):

            return {
                "name": "Domain Extension",
                "points": 1,
                "severity": "MEDIUM",
                "message": f"Potentially risky domain extension detected ({tld})"
            }

    return {
        "name": "Domain Extension",
        "points": 0,
        "severity": "SAFE",
        "message": "No flagged domain extension detected"
    }


# ==========================================================
# MULTIPLE DOT CHECK
# ==========================================================

def check_dots(hostname):

    dot_count = hostname.count(".")

    if dot_count >= 5:

        return {
            "name": "Domain Complexity",
            "points": 1,
            "severity": "MEDIUM",
            "message": f"Unusually complex domain detected ({dot_count} dots)"
        }

    return {
        "name": "Domain Complexity",
        "points": 0,
        "severity": "SAFE",
        "message": f"Normal domain complexity ({dot_count} dots)"
    }


# ==========================================================
# RISK CLASSIFICATION
# ==========================================================

def classify_risk(score):

    if score <= 1:

        return "SAFE"

    elif score <= 3:

        return "CAUTION"

    elif score <= 6:

        return "SUSPICIOUS"

    else:

        return "HIGH RISK"


# ==========================================================
# MAIN ANALYSIS
# ==========================================================

def analyze_url(url):

    parsed = urlparse(url)

    hostname = parsed.hostname

    results = []

    results.append(check_https(url))
    results.append(check_ip_address(hostname))
    results.append(check_suspicious_words(url))
    results.append(check_look_alike_domain(url))
    results.append(check_url_length(url))
    results.append(check_hyphens(hostname))
    results.append(check_subdomains(hostname))
    results.append(check_at_symbol(url))
    results.append(check_url_encoding(url))
    results.append(check_tld(hostname))
    results.append(check_dots(hostname))

    total_score = 0

    for result in results:
        total_score += result["points"]

    verdict = classify_risk(total_score)

    return results, total_score, verdict


# ==========================================================
# DISPLAY ANALYSIS
# ==========================================================

def display_results(url, results, score, verdict):

    print_section("PHISHING ANALYSIS REPORT")

    print(f"URL: {url}")

    print()
    print("Detection Results:")

    for result in results:

        if result["points"] == 0:

            symbol = GREEN + "[✓]" + RESET

        else:

            symbol = RED + "[!]" + RESET

        print(
            f"{symbol} {result['name']}: "
            f"{result['message']}"
        )

    print()

    print(CYAN + "=" * 60 + RESET)

    print(f"Risk Score : {score}/10+")

    if verdict == "SAFE":

        print(GREEN + "Verdict    : SAFE" + RESET)

    elif verdict == "CAUTION":

        print(YELLOW + "Verdict    : CAUTION" + RESET)

    elif verdict == "SUSPICIOUS":

        print(RED + "Verdict    : SUSPICIOUS" + RESET)

    else:

        print(RED + "Verdict    : HIGH RISK" + RESET)

    print(CYAN + "=" * 60 + RESET)


# ==========================================================
# SAVE REPORT
# ==========================================================

def save_report(url, score, verdict):

    filename = "phishing_scan_history.csv"

    file_exists = os.path.exists(filename)

    with open(
        filename,
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        if not file_exists:

            writer.writerow([
                "Date",
                "URL",
                "Risk Score",
                "Verdict"
            ])

        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            url,
            score,
            verdict
        ])

    print()
    print(GREEN + "Scan saved to phishing_scan_history.csv" + RESET)


# ==========================================================
# MAIN PROGRAM
# ==========================================================

def main():

    print_banner()

    while True:

        url = input(
            "Enter a URL to scan "
            "(or type 'exit' to quit): "
        )

        if url.lower() == "exit":
            print()
            print(CYAN + "Thank you for using Phishing Link Checker." + RESET)
            break

        url = prepare_url(url)

        if not is_valid_url(url):

            print(RED + "Invalid URL. Please try again." + RESET)
            continue

        try:

            results, score, verdict = analyze_url(url)

            display_results(
                url,
                results,
                score,
                verdict
            )

            save_report(
                url,
                score,
                verdict
            )

        except Exception as error:

            print()
            print(
                RED +
                "An error occurred while analyzing the URL." +
                RESET
            )

            print("Error:", error)


# ==========================================================
# START PROGRAM
# ==========================================================

if __name__ == "__main__":
    main()