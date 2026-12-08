"""FR-11 explanations — deterministic knowledge base keyed by vulnerability type.

Grounding rule (SRS 1.4C): explanations are generated ONLY for findings the
scanners actually produced, from the finding's own evidence. Nothing here
invents a vulnerability. If OPENAI_API_KEY / LLM_API_KEY is set, `enrich()`
may optionally ask an LLM to rephrase the simple explanation — the knowledge
base output is the fallback and the default.
"""
from __future__ import annotations

import httpx

from ..config import get_settings

KB: dict[str, dict[str, str]] = {
    "sql_injection": {
        "simple": "The app builds database questions by gluing user input into the question text. An attacker can change the question itself and read or modify data they should never see.",
        "technical": "User-controlled input reaches a SQL string via formatting/concatenation instead of bound parameters, so the input is parsed as SQL syntax (classic CWE-89).",
        "impact": "Attackers may read, modify or delete database contents, bypass login, or extract password hashes.",
        "example": "# Safe: parameterized query\ncursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))",
    },
    "xss": {
        "simple": "The app displays data without cleaning it first. An attacker can sneak in a small script that runs in other visitors' browsers.",
        "technical": "Untrusted data reaches an HTML/DOM sink without output encoding or sanitization (CWE-79), so the browser executes it as code in the site's origin.",
        "impact": "Session hijacking, account actions performed as the victim, defacement, and phishing from a trusted page.",
        "example": "// Safe: insert as text, not HTML\nelement.textContent = userInput;",
    },
    "secret_exposed": {
        "simple": "A password or key is written directly inside the code. Anyone who can see the code — now or from old copies — owns that key.",
        "technical": "Credentials are committed to source (CWE-798). Version history makes removal alone insufficient: the value must be rotated.",
        "impact": "Full compromise of the associated service: databases, cloud accounts, payment or AI APIs.",
        "example": "import os\napi_key = os.environ[\"API_KEY\"]  # loaded from environment, never hardcoded",
    },
    "weak_crypto": {
        "simple": "An old, weak protection method is being used — like a lock that can be picked in seconds with modern computers.",
        "technical": "Broken or risky cryptographic primitives (MD5/SHA-1, DES, ECB, predictable RNG — CWE-327/338) do not provide the security property the code expects.",
        "impact": "Passwords can be cracked quickly, encrypted data can be read, and predictable tokens can be guessed.",
        "example": "import secrets\ntoken = secrets.token_urlsafe(32)  # cryptographic random",
    },
    "command_execution": {
        "simple": "The app runs system commands. If an attacker controls any part of the command, they can run their own commands on the server.",
        "technical": "Input can reach a shell or eval sink (CWE-78 / CWE-95), turning data into operating-system or code execution.",
        "impact": "Complete server compromise: files, databases and credentials on the machine.",
        "example": "import subprocess\nsubprocess.run([\"ls\", safe_dir], shell=False, check=True)",
    },
    "insecure_deserialization": {
        "simple": "The app unpacks data in a format that can carry hidden instructions. Unpacking attacker data can run their code.",
        "technical": "Untrusted data is deserialized with pickle/unsafe YAML/PHP unserialize (CWE-502), allowing object-graph attacks up to code execution.",
        "impact": "Remote code execution or privilege escalation on the server.",
        "example": "import yaml\ndata = yaml.safe_load(text)  # never yaml.load on untrusted data",
    },
    "insecure_configuration": {
        "simple": "A safety switch has been turned off in the settings or code, making the app easier to attack than it needs to be.",
        "technical": "Security-relevant configuration weakens a platform control (TLS verification, debug mode, CORS) — CWE-16 class issues.",
        "impact": "Man-in-the-middle attacks, information leaks, or cross-site API abuse depending on the setting.",
        "example": "# Keep verification ON\nresponse = requests.get(url, verify=True)",
    },
    "insecure_auth": {
        "simple": "The login or password check is done in a way that can leak information or accept the wrong password.",
        "technical": "Authentication logic uses unsafe comparisons or storage patterns (CWE-208/CWE-916 class), weakening credential protection.",
        "impact": "Account takeover through timing leaks or offline password cracking.",
        "example": "from passlib.hash import bcrypt\nok = bcrypt.verify(provided, stored_hash)",
    },
    "dependency_vulnerability": {
        "simple": "One of the ready-made libraries this app uses has a known security hole, published in a public database.",
        "technical": "A pinned dependency version matches a known advisory in the OSV database; the vulnerable code path ships with the application.",
        "impact": "Depends on the advisory — ranges from information leaks to remote code execution.",
        "example": "# Upgrade to the fixed version named in the remediation, then re-run the scan.",
    },
    "missing_security_header": {
        "simple": "The website is missing a small safety instruction for browsers — like a shop without a 'no entry' sign on the staff door.",
        "technical": "A standard HTTP response header that constrains browser behaviour is absent, removing a defence-in-depth layer.",
        "impact": "Increased impact of XSS, clickjacking, MIME-sniffing or downgrade attacks.",
        "example": "# Example (nginx)\nadd_header X-Content-Type-Options nosniff;",
    },
    "insecure_cookie": {
        "simple": "A login cookie is missing its safety flags, so it can be stolen or sent where it should not go.",
        "technical": "Set-Cookie lacks Secure/HttpOnly/SameSite attributes (CWE-614/1004/1275), exposing the session to network theft, script access or CSRF.",
        "impact": "Session hijacking and account takeover.",
        "example": "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/",
    },
    "tls_issue": {
        "simple": "The connection to the website is not properly encrypted, or its certificate cannot be trusted.",
        "technical": "HTTPS is absent or the TLS certificate fails validation (expired, wrong host, untrusted chain).",
        "impact": "Attackers on the network can read or change traffic, including passwords.",
        "example": "# Redirect all HTTP to HTTPS and renew the certificate before it expires.",
    },
    "exposed_file": {
        "simple": "A private file that should never be public can be downloaded by anyone who guesses its address.",
        "technical": "Sensitive files (.env, .git, credential files, config backups) are web-accessible, disclosing secrets and source code.",
        "impact": "Credential theft and full application or cloud-account compromise.",
        "example": "# nginx: block sensitive files\nlocation ~ /\\.(env|git) { deny all; }",
    },
    "directory_listing": {
        "simple": "The server shows a list of files in a folder to anyone who visits — including files that were never meant to be shared.",
        "technical": "Auto-indexing is enabled, exposing file names and structure that help attackers find sensitive files.",
        "impact": "Information disclosure that leads attackers to backups, configs and uploads.",
        "example": "# nginx\nautoindex off;",
    },
    "information_disclosure": {
        "simple": "The website tells visitors technical details about itself that help attackers plan an attack.",
        "technical": "Banner/version information is disclosed in response headers, enabling targeted exploitation of known flaws.",
        "impact": "Faster, more targeted attacks against the exact software version in use.",
        "example": "# Remove or genericise the Server header in the server configuration.",
    },
    "availability": {
        "simple": "VibeGuard could not open the website, so most checks could not run.",
        "technical": "The target did not respond to safe GET requests within the timeout.",
        "impact": "No security conclusion can be drawn from an unreachable target.",
        "example": "# Check the URL is correct and publicly reachable, then re-run the scan.",
    },
}

GENERIC = {
    "simple": "VibeGuard's scanner found a pattern that is known to be risky in applications like yours.",
    "technical": "The finding is based on the scanner evidence recorded with this result.",
    "impact": "Impact depends on how this code path is used; review the evidence and fix the pattern.",
    "example": "# See the remediation guidance for the safe pattern for this issue.",
}


def explain(finding: dict) -> dict:
    """Return a copy of the finding enriched with FR-11 explanation fields."""
    kb = KB.get(str(finding.get("vulnerability_type", "")), GENERIC)
    out = dict(finding)
    out["simple_explanation"] = kb["simple"]
    out["technical_explanation"] = kb["technical"]
    out["potential_impact"] = kb["impact"]
    out["secure_example"] = kb["example"]
    if not out.get("remediation"):
        out["remediation"] = "Review the affected code and apply the secure pattern described in the explanation."
    return out


async def maybe_llm_enrich(finding_with_explanation: dict) -> dict:
    """Optional LLM rephrasing of the simple explanation (Phase 5, optional).

    Only runs when an API key is configured. Sends the finding's title/type
    and masked evidence only — never source code or full secrets. Any failure
    silently keeps the knowledge-base text.
    """
    settings = get_settings()
    key = settings.openai_api_key or settings.llm_api_key
    if not key:
        return finding_with_explanation
    try:
        async with httpx.AsyncClient(timeout=20.0, trust_env=False) as client:
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {key}"},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [
                        {"role": "system", "content": "Rewrite the explanation in very simple English for a beginner developer. Do not add new vulnerabilities or claims."},
                        {"role": "user", "content": (
                            f"Finding: {finding_with_explanation.get('vulnerability_title')} "
                            f"({finding_with_explanation.get('vulnerability_type')}). "
                            f"Current explanation: {finding_with_explanation.get('simple_explanation')}")},
                    ],
                    "max_tokens": 120,
                },
            )
            resp.raise_for_status()
            text = resp.json()["choices"][0]["message"]["content"].strip()
            if text:
                out = dict(finding_with_explanation)
                out["simple_explanation"] = text
                return out
    except Exception:  # noqa: BLE001
        pass
    return finding_with_explanation
