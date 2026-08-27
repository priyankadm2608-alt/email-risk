import re
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse


# -----------------------------
# Phishing indicators
# -----------------------------
URGENCY_WORDS = [
    "urgent", "immediately", "act now", "verify your account",
    "account suspended", "account locked", "confirm your identity",
    "password expires", "security alert", "payment required"
]

SUSPICIOUS_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs",
    ".ps1", ".jar", ".hta", ".iso"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"
]


def extract_body(msg):
    """Extract readable text from the email."""
    text_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    text_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        try:
            text_parts.append(msg.get_content())
        except Exception:
            pass

    return "\n".join(text_parts)


def analyze_email(filename):
    with open(filename, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    findings = []

    sender = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    authentication = msg.get("Authentication-Results", "")
    received_spf = msg.get("Received-SPF", "")

    body = extract_body(msg)

    # -----------------------------
    # Header checks
    # -----------------------------

    if sender and reply_to:
        sender_domain = re.search(r"@([\w.-]+)", sender)
        reply_domain = re.search(r"@([\w.-]+)", reply_to)

        if sender_domain and reply_domain:
            if sender_domain.group(1).lower() != reply_domain.group(1).lower():
                findings.append(
                    "WARNING: From domain and Reply-To domain differ."
                )

    if not authentication:
        findings.append(
            "WARNING: Authentication-Results header is missing."
        )

    auth_lower = authentication.lower()

    if "spf=fail" in auth_lower:
        findings.append("WARNING: SPF authentication failed.")

    if "dkim=fail" in auth_lower:
        findings.append("WARNING: DKIM authentication failed.")

    if "dmarc=fail" in auth_lower:
        findings.append("WARNING: DMARC authentication failed.")

    if "fail" in received_spf.lower():
        findings.append("WARNING: Received-SPF indicates failure.")

    # -----------------------------
    # Urgency / social engineering
    # -----------------------------

    body_lower = body.lower()

    for word in URGENCY_WORDS:
        if word in body_lower:
            findings.append(
                f"WARNING: Urgency/social-engineering phrase detected: "
                f"'{word}'"
            )

    # -----------------------------
    # URL checks
    # -----------------------------

    urls = re.findall(r"https?://[^\s<>\"]+", body)

    for url in urls:
        clean_url = url.rstrip(".,);]")

        try:
            parsed = urlparse(clean_url)
            domain = parsed.netloc.lower()

            if domain.startswith("www."):
                domain = domain[4:]

            if domain in SHORTENERS:
                findings.append(
                    f"WARNING: URL shortener detected: {domain}"
                )

            # Detect IP-based URLs
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain):
                findings.append(
                    f"WARNING: URL uses an IP address: {domain}"
                )

            # Basic suspicious URL patterns
            if "@" in parsed.netloc:
                findings.append(
                    f"WARNING: URL contains '@' in hostname: {clean_url}"
                )

        except Exception:
            findings.append(f"WARNING: Could not parse URL: {clean_url}")

    # -----------------------------
    # Attachment checks
    # -----------------------------

    for part in msg.walk():
        filename_attached = part.get_filename()

        if filename_attached:
            lower_name = filename_attached.lower()

            for extension in SUSPICIOUS_EXTENSIONS:
                if lower_name.endswith(extension):
                    findings.append(
                        f"WARNING: Potentially risky attachment: "
                        f"{filename_attached}"
                    )

    # -----------------------------
    # Results
    # -----------------------------

    print("\n" + "=" * 60)
    print("EMAIL PHISHING & SPOOFING ANALYZER")
    print("=" * 60)

    print(f"From       : {sender}")
    print(f"Reply-To   : {reply_to if reply_to else 'Not specified'}")
    print(f"Return-Path: {return_path if return_path else 'Not specified'}")

    print("\nAnalysis Results")
    print("-" * 60)

    if not findings:
        print("No obvious phishing indicators detected.")
    else:
        for finding in findings:
            print(finding)

    print("\nTotal indicators detected:", len(findings))

    if len(findings) >= 4:
        print("Risk assessment: HIGH")
    elif len(findings) >= 2:
        print("Risk assessment: MEDIUM")
    elif len(findings) == 1:
        print("Risk assessment: LOW")
    else:
        print("Risk assessment: NO OBVIOUS INDICATORS")

    print("=" * 60)


# -----------------------------
# Main program
# -----------------------------

if __name__ == "__main__":
    filename = input("Enter .eml file path: ").strip()

    try:
        analyze_email(filename)
    except FileNotFoundError:
        print("ERROR: Email file was not found.")
    except Exception as e:
        print("ERROR:", e)
