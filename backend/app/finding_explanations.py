EXPLANATIONS = {
    "exposed-panels": "This shows that an admin panel that should normally be hidden is publicly accessible. An attacker could attempt to log in here.",
    "tech-detect": "This finding reveals which software/version the server is running. Not dangerous on its own, but it gives an attacker information.",
    "exposure": "This shows that a file/piece of information that should be closed off is publicly accessible.",
    "misconfig": "This shows that the server is configured incorrectly/insecurely.",
    "default-login": "This shows that the system is still protected by a default username/password - this is a very critical risk.",
    "sqli": "This shows that an attacker could send malicious commands directly to the database - this is a very serious risk.",
    "xss": "This shows that an attacker could inject malicious code into the page and affect other users.",
    "takeover": "This shows that a subdomain has been left unclaimed and could be taken over.",
}
DEFAULT_EXPLANATION = "A detailed explanation for this finding has not been defined yet."

def explain_finding(tags):
    for tag in (tags or []):
        if tag in EXPLANATIONS:
            return EXPLANATIONS[tag]
    return DEFAULT_EXPLANATION