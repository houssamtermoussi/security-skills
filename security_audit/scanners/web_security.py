from __future__ import annotations

import re
from pathlib import Path

from security_audit.models import Finding, ScannerResult, Severity
from security_audit.scanners._fs import iter_files, is_probably_text, read_text

# Defensive static checks for common web-app weaknesses (OWASP-oriented).
# Detection only — no payloads, no attack steps.
WEB_RULES: list[tuple[str, Severity, str, re.Pattern[str], str]] = [
    (
        "Possible XSS: unescaped template output",
        Severity.HIGH,
        "CWE-79",
        re.compile(
            r"(?:"
            r"\{\{\s*[^}|]+?\s*\}\}|"  # Jinja/Mustache raw-ish
            r"\{\!\s*[^}]+?\s*!\}|"  # Mustache unescaped
            r"<%=\s*[^%]+?\s*%>|"  # EJS/ERB
            r"dangerouslySetInnerHTML|"
            r"v-html\s*="
            r")"
        ),
        "Escape/encode output by default; use safe templating and CSP.",
    ),
    (
        "Possible XSS sink (DOM)",
        Severity.MEDIUM,
        "CWE-79",
        re.compile(
            r"(?i)(?:\.innerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\()"
        ),
        "Prefer textContent/createElement; sanitize HTML if markup is required.",
    ),
    (
        "SQL query built with string concatenation / formatting",
        Severity.HIGH,
        "CWE-89",
        re.compile(
            r"(?i)(?:"
            r"(?:SELECT|INSERT|UPDATE|DELETE)\s+.+(?:\+|%\s*\(|\.format\s*\(|f['\"].*\{)|"
            r"(?:execute|query|raw)\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\+|`[^`]*\$\{)"
            r")"
        ),
        "Use parameterized queries / ORM bind parameters; never concatenate user input.",
    ),
    (
        "Possible CSRF: state-changing route without CSRF protection hint",
        Severity.MEDIUM,
        "CWE-352",
        re.compile(
            r"(?i)(?:@csrf_exempt|csrf\s*:\s*false|csrfProtection\s*=\s*false|"
            r"CSRF_COOKIE_SECURE\s*=\s*False|csrf\.check\s*=\s*False)"
        ),
        "Enable CSRF tokens for cookie-based sessions; avoid csrf_exempt unless justified.",
    ),
    (
        "Insecure cookie flags",
        Severity.HIGH,
        "CWE-614",
        re.compile(
            r"(?i)(?:"
            r"SESSION_COOKIE_SECURE\s*=\s*False|"
            r"CSRF_COOKIE_SECURE\s*=\s*False|"
            r"SESSION_COOKIE_HTTPONLY\s*=\s*False|"
            r"secure\s*:\s*false.{0,40}cookie|"
            r"httpOnly\s*:\s*false|"
            r"set_cookie\([^)]*secure\s*=\s*False|"
            r"SameSite\s*=\s*None(?![^;\n]*Secure)"
            r")"
        ),
        "Set Secure, HttpOnly, and SameSite on session/auth cookies.",
    ),
    (
        "Missing / weak security header configuration",
        Severity.MEDIUM,
        "CWE-693",
        re.compile(
            r"(?i)(?:"
            r"X-Frame-Options['\"]?\s*[:=]\s*['\"]?ALLOWALL|"
            r"Content-Security-Policy['\"]?\s*[:=]\s*['\"]?\*|"
            r"helmet\s*\(\s*\{\s*contentSecurityPolicy\s*:\s*false|"
            r"SECURE_BROWSER_XSS_FILTER\s*=\s*False|"
            r"SECURE_CONTENT_TYPE_NOSNIFF\s*=\s*False|"
            r"X_FRAME_OPTIONS\s*=\s*['\"]?ALLOW"
            r")"
        ),
        "Configure CSP, X-Frame-Options/frame-ancestors, nosniff, and HSTS for production.",
    ),
    (
        "Open redirect / unvalidated redirect",
        Severity.MEDIUM,
        "CWE-601",
        re.compile(
            r"(?i)(?:"
            r"redirect\s*\(\s*(?:request\.|req\.|params\.|query\.|body\.)|"
            r"HttpResponseRedirect\s*\(\s*request\.|"
            r"res\.redirect\s*\(\s*(?:req\.|request\.)|"
            r"next\s*=\s*request\.(?:GET|POST|args)"
            r")"
        ),
        "Validate redirects against an allow-list of relative paths/domains.",
    ),
    (
        "Possible SSRF: server fetch of user-controlled URL",
        Severity.HIGH,
        "CWE-918",
        re.compile(
            r"(?i)(?:"
            r"requests\.(?:get|post|put|delete|head|request)\s*\(\s*(?:url|target|link|href|request\.|req\.)|"
            r"urllib\.request\.urlopen\s*\(\s*(?:url|request\.|req\.)|"
            r"fetch\s*\(\s*(?:req\.|request\.|url|target)|"
            r"axios\.(?:get|post)\s*\(\s*(?:req\.|request\.|url)"
            r")"
        ),
        "Do not fetch arbitrary user URLs; allow-list hosts/schemes and block link-local/metadata IPs.",
    ),
    (
        "Hardcoded JWT / weak JWT algorithm",
        Severity.HIGH,
        "CWE-347",
        re.compile(
            r"(?i)(?:"
            r"algorithms?\s*=\s*\[[^\]]*['\"]none['\"]|"
            r"algorithm\s*[:=]\s*['\"]none['\"]|"
            r"jwt\.decode\s*\([^)]*verify\s*=\s*False|"
            r"JWT_SECRET\s*=\s*['\"][^'\"]{1,16}['\"]|"
            r"secretOrKey\s*:\s*['\"][^'\"]{1,16}['\"]"
            r")"
        ),
        "Use strong secrets, explicit algorithms (HS256/RS256), and always verify signatures.",
    ),
    (
        "Authentication / authorization bypass smell",
        Severity.HIGH,
        "CWE-284",
        re.compile(
            r"(?i)(?:"
            r"@login_required\s*=\s*False|"
            r"auth\s*:\s*false|"
            r"requireAuth\s*:\s*false|"
            r"is_admin\s*=\s*True\b|"
            r"role\s*=\s*['\"]admin['\"].*#\s*(?:todo|hack|bypass)|"
            r"if\s+True\s*:\s*(?:#\s*)?(?:skip|bypass).*(?:auth|permission)"
            r")"
        ),
        "Enforce authz on every sensitive route; deny by default.",
    ),
    (
        "File upload without type/size checks",
        Severity.MEDIUM,
        "CWE-434",
        re.compile(
            r"(?i)(?:"
            r"save\s*\(\s*(?:request\.FILES|req\.file|file\.path)|"
            r"multer\s*\(\s*\)|"
            r"upload_to\s*=|"
            r"\.save\([^)]*filename"
            r")"
        ),
        "Validate extension/MIME, enforce size limits, store outside webroot, rename uploads.",
    ),
    (
        "Mass assignment / unrestricted request body bind",
        Severity.MEDIUM,
        "CWE-915",
        re.compile(
            r"(?i)(?:"
            r"\.update\s*\(\s*(?:request\.(?:data|json|POST|form)|req\.body)\s*\)|"
            r"Object\.assign\s*\([^,]+,\s*req\.body|"
            r"\.\.\.req\.body|"
            r"setattr\s*\(\s*\w+\s*,\s*request\."
            r")"
        ),
        "Bind only allow-listed fields; never pass raw request bodies into models.",
    ),
    (
        "Debug / verbose error pages enabled",
        Severity.HIGH,
        "CWE-489",
        re.compile(
            r"(?i)(?:"
            r"DEBUG\s*=\s*True|"
            r"app\.debug\s*=\s*True|"
            r"flask\.Flask\([^)]*debug\s*=\s*True|"
            r"NODE_ENV\s*=\s*['\"]development['\"]|"
            r"express\.errorHandler|"
            r"APP_DEBUG\s*=\s*(?:true|1)"
            r")"
        ),
        "Disable debug/stack traces in production; use generic error pages.",
    ),
    (
        "Password / credential in URL query",
        Severity.HIGH,
        "CWE-598",
        re.compile(
            r"(?i)(?:https?://[^\s'\"`]*(?:password|passwd|pwd|token|api_key|apikey)=)"
        ),
        "Never put secrets in URLs (logs/referrers); use headers or POST body over HTTPS.",
    ),
    (
        "HTTP (cleartext) used for auth/API",
        Severity.MEDIUM,
        "CWE-319",
        re.compile(
            r"(?i)(?:(?:login|auth|oauth|token|api)[^\n]{0,60}http://|"
            r"http://[^\s'\"`]*(?:login|auth|oauth|token))"
        ),
        "Force HTTPS (HSTS) for all authentication and API traffic.",
    ),
    (
        "CORS reflects / allows any origin with credentials",
        Severity.HIGH,
        "CWE-942",
        re.compile(
            r"(?i)(?:"
            r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|"
            r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|"
            r"origin\s*:\s*true.{0,80}credentials\s*:\s*true|"
            r"credentials\s*:\s*true.{0,80}origin\s*:\s*['\"]?\*"
            r")"
        ),
        "Never combine Allow-Origin: * with credentials; allow-list exact origins.",
    ),
]

WEB_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".html",
    ".htm",
    ".vue",
    ".svelte",
    ".ejs",
    ".hbs",
    ".jinja",
    ".j2",
    ".yml",
    ".yaml",
    ".json",
    ".env",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
}


def scan_web_security(root: Path) -> ScannerResult:
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    for path in iter_files(root):
        suffix = path.suffix.lower()
        name = path.name.lower()
        if suffix not in WEB_EXTENSIONS and not name.startswith(".env"):
            continue
        if not is_probably_text(path):
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = str(path.relative_to(root))
        for title, severity, cwe, pattern, recommendation in WEB_RULES:
            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                    continue
                if not pattern.search(line):
                    continue
                key = (rel, line_no, title)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        scanner="web_security",
                        title=title,
                        severity=severity,
                        file=rel,
                        line=line_no,
                        detail=stripped[:200],
                        recommendation=recommendation,
                        cwe=cwe,
                    )
                )

    return ScannerResult(name="web_security", findings=findings)
