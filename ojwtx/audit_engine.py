from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence
import re
import time

from .claims_analyzer import analyze_required_claims
from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import SEVERITIES, _SEV_PENALTY, finding
from .jwt_core import _ASYM_ALGS, _HMAC_ALGS, _NONE_ALGS, claim_time_human, decode_jwt
from .ui_primitives import stamp
from .weak_secrets import crack_hs_secret, load_wordlist

# ═══════════════════════════════════════════════════════════════
# SECURITY AUDIT ENGINE
# ═══════════════════════════════════════════════════════════════


_KID_TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/|/windows/|\\\\|file:|php://|data:)",
    re.IGNORECASE,
)
_JWKS_URL_HINT_RE = re.compile(
    r"(https?://|jwks|/\.well-known/|keys\.json|openid-configuration)",
    re.IGNORECASE,
)
_UNESCAPED_HTML_RE = re.compile(r"[<>\"'`]")

def _now_ts() -> int:
    return int(time.time())

def audit_algorithm(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    alg = decoded.get("alg") or ""
    alg_l = alg.lower()
    hdr = decoded.get("header") or {}

    if not alg:
        findings.append(finding(
            "algorithm", "missing_alg", "critical",
            "Missing alg header parameter",
            "The JWT header has no 'alg' field. Verifiers may reject or mishandle it.",
            "Always set an explicit, strong algorithm (e.g. RS256 or HS256 with a strong key).",
            evidence=str(hdr),
        ))
        return findings

    if alg in _NONE_ALGS or alg_l == "none":
        findings.append(finding(
            "algorithm", "alg_none", "critical",
            "Algorithm is 'none' (unsecured JWT)",
            "alg:none disables signature verification. Attackers can forge arbitrary claims.",
            "Reject tokens with alg=none. Require a cryptographic algorithm on the server.",
            evidence=f"alg={alg}",
        ))
    elif alg.upper() in _HMAC_ALGS:
        findings.append(finding(
            "algorithm", "alg_hmac", "info",
            f"HMAC algorithm in use ({alg.upper()})",
            "Symmetric HS* algorithms require a high-entropy shared secret. "
            "Key confusion attacks are possible if the verifier also accepts RS*.",
            "Use a long random secret (≥32 bytes). Prefer asymmetric RS*/ES* for multi-party systems.",
            evidence=f"alg={alg}",
        ))
        if CONFIG.get("warn_hs_rs", True):
            findings.append(finding(
                "algorithm", "hs_rs_confusion", "medium",
                "HS/RS algorithm confusion risk",
                "If a service verifies RS256 tokens but also accepts HS256, an attacker may "
                "sign a token with HS256 using the public RSA key as the HMAC secret.",
                "Pin allowed algorithms server-side. Never let the token header choose freely "
                "between HS* and RS*. Separate verification paths.",
                evidence=f"alg={alg}",
            ))
    elif alg.upper() in _ASYM_ALGS:
        findings.append(finding(
            "algorithm", "alg_asymmetric", "info",
            f"Asymmetric algorithm declared ({alg.upper()})",
            "OJwtX decodes RS*/ES*/PS*/EdDSA tokens but does not perform asymmetric "
            "cryptographic verification (stdlib-only). Signature integrity is NOT checked.",
            "Verify asymmetrically with a proper JWKS and a crypto library in production.",
            evidence=f"alg={alg}",
        ))
    else:
        findings.append(finding(
            "algorithm", "alg_unknown", "high",
            f"Unknown or uncommon algorithm: {alg}",
            "Non-standard alg values may indicate misconfiguration or an attack probe.",
            "Allow-list known algorithms only.",
            evidence=f"alg={alg}",
        ))

    # empty signature with non-none alg
    if alg_l != "none" and alg not in _NONE_ALGS:
        sig = decoded.get("signature_b64") or ""
        if not sig and not decoded.get("is_jwe"):
            findings.append(finding(
                "algorithm", "missing_sig", "critical",
                "Non-none alg but signature segment empty",
                "Header claims a signing algorithm but no signature bytes are present.",
                "Reject incomplete tokens.",
                evidence=f"parts={len(decoded.get('parts') or [])}",
            ))
    return findings

def audit_timing(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    payload = decoded.get("payload") or {}
    if not isinstance(payload, dict) or payload.get("_jwe"):
        return findings
    skew = int(CONFIG.get("clock_skew_secs", 60) or 60)
    now = _now_ts()

    exp = payload.get("exp")
    nbf = payload.get("nbf")
    iat = payload.get("iat")

    if CONFIG.get("require_exp", True) and exp is None:
        findings.append(finding(
            "timing", "missing_exp", "high",
            "Missing exp (expiration) claim",
            "Tokens without exp can live forever if stolen.",
            "Always include exp. Prefer short-lived access tokens.",
        ))
    elif exp is not None:
        try:
            exp_i = int(exp)
            if now > exp_i + skew:
                findings.append(finding(
                    "timing", "expired", "high",
                    "Token is expired",
                    f"exp={claim_time_human(exp_i)}; now≈{now}; skew={skew}s",
                    "Issue a fresh token; ensure clocks are NTP-synced.",
                    evidence=str(exp_i),
                ))
            elif now > exp_i:
                findings.append(finding(
                    "timing", "expired_within_skew", "medium",
                    "Token expired within clock-skew window",
                    f"exp={claim_time_human(exp_i)}; within ±{skew}s of now.",
                    "Tighten skew or renew sooner.",
                    evidence=str(exp_i),
                ))
            else:
                ttl = exp_i - now
                findings.append(finding(
                    "timing", "exp_ok", "pass",
                    "exp claim present and not expired",
                    f"expires in ~{ttl}s — {claim_time_human(exp_i)}",
                ))
                if ttl > 86400 * 30:
                    findings.append(finding(
                        "timing", "long_lived", "low",
                        "Very long-lived token (>30 days)",
                        f"TTL ≈ {ttl // 86400} days. Stolen tokens remain useful longer.",
                        "Prefer short TTL + refresh tokens.",
                        evidence=str(ttl),
                    ))
        except (TypeError, ValueError):
            findings.append(finding(
                "timing", "bad_exp", "medium",
                "exp claim is not a NumericDate integer",
                f"exp={exp!r}",
                "Use seconds since epoch (NumericDate).",
            ))

    if nbf is not None:
        try:
            nbf_i = int(nbf)
            if now + skew < nbf_i:
                findings.append(finding(
                    "timing", "nbf_future", "medium",
                    "Token not yet valid (nbf in the future)",
                    f"nbf={claim_time_human(nbf_i)}",
                    "Check clock skew between issuer and verifier.",
                    evidence=str(nbf_i),
                ))
            else:
                findings.append(finding(
                    "timing", "nbf_ok", "pass",
                    "nbf claim acceptable",
                    claim_time_human(nbf_i),
                ))
        except (TypeError, ValueError):
            findings.append(finding(
                "timing", "bad_nbf", "low",
                "nbf claim is not a NumericDate integer",
                f"nbf={nbf!r}",
            ))

    if iat is not None:
        try:
            iat_i = int(iat)
            if iat_i > now + skew + 300:
                findings.append(finding(
                    "timing", "iat_future", "medium",
                    "iat is significantly in the future",
                    f"iat={claim_time_human(iat_i)}",
                    "Possible clock skew or forged timestamp.",
                    evidence=str(iat_i),
                ))
            elif iat_i < now - (86400 * 365 * 5):
                findings.append(finding(
                    "timing", "iat_ancient", "low",
                    "iat is more than 5 years ago",
                    claim_time_human(iat_i),
                ))
            else:
                findings.append(finding(
                    "timing", "iat_ok", "pass",
                    "iat claim looks reasonable",
                    claim_time_human(iat_i),
                ))
            if exp is not None:
                try:
                    if int(exp) < iat_i:
                        findings.append(finding(
                            "timing", "exp_before_iat", "high",
                            "exp is earlier than iat",
                            f"iat={iat_i}, exp={exp}",
                            "Fix token issuance logic.",
                        ))
                except (TypeError, ValueError):
                    pass
        except (TypeError, ValueError):
            findings.append(finding(
                "timing", "bad_iat", "low",
                "iat claim is not a NumericDate integer",
                f"iat={iat!r}",
            ))
    return findings

def audit_size(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    size = int(decoded.get("size") or 0)
    limit = int(CONFIG.get("max_token_bytes", 8192) or 8192)
    if size > limit:
        findings.append(finding(
            "size", "oversized", "medium",
            f"Token oversized ({size} bytes > {limit})",
            "Large tokens waste bandwidth and may indicate claim stuffing or embedded blobs.",
            "Keep JWTs small; store bulky data server-side.",
            evidence=str(size),
        ))
    elif size > 4096:
        findings.append(finding(
            "size", "large", "low",
            f"Token is large ({size} bytes)",
            "Consider trimming claims for cookie / header transport limits.",
            evidence=str(size),
        ))
    else:
        findings.append(finding(
            "size", "size_ok", "pass",
            f"Token size OK ({size} bytes)",
            f"under limit {limit}",
        ))
    return findings

def audit_sensitive_claims(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    payload = decoded.get("payload") or {}
    if not isinstance(payload, dict) or payload.get("_jwe"):
        return findings
    sensitive = [str(x).lower() for x in (CONFIG.get("sensitive_claims") or [])]
    hits: List[str] = []
    for k, v in payload.items():
        kl = str(k).lower()
        if kl in sensitive or any(s in kl for s in sensitive if len(s) >= 3):
            hits.append(str(k))
        # also scan string values for obvious patterns
        if isinstance(v, str):
            if re.search(r"\b\d{3}-\d{2}-\d{4}\b", v):  # SSN-like
                hits.append(f"{k}(ssn-like-value)")
            if re.search(r"\b(?:\d[ -]*?){13,19}\b", v) and "card" in kl:
                hits.append(f"{k}(card-like-value)")
    if hits:
        findings.append(finding(
            "claims", "sensitive", "high",
            "Sensitive claims present in JWT payload",
            "JWTs are often base64-only (not encrypted). Secrets in claims are visible to anyone holding the token.",
            "Never put passwords, SSNs, card numbers, or private keys in JWT claims. Use JWE if confidentiality is required.",
            evidence=", ".join(sorted(set(hits))),
        ))
    else:
        findings.append(finding(
            "claims", "sensitive_ok", "pass",
            "No configured sensitive claim names detected",
            "Scanned against config sensitive_claims list.",
        ))
    return findings

def audit_kid(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    kid = decoded.get("kid") or ""
    if not kid:
        findings.append(finding(
            "kid", "no_kid", "info",
            "No kid (key ID) in header",
            "Optional, but helpful for JWKS key rotation.",
        ))
        return findings
    if _KID_TRAVERSAL_RE.search(kid):
        findings.append(finding(
            "kid", "kid_traversal", "critical",
            "kid looks like path traversal / file URI",
            "Some flawed verifiers use kid as a filesystem path to load HMAC secrets.",
            "Treat kid as an opaque identifier only. Never map it directly to file paths.",
            evidence=kid[:200],
        ))
    if _JWKS_URL_HINT_RE.search(kid) and ("http://" in kid.lower() or "https://" in kid.lower()):
        findings.append(finding(
            "kid", "kid_url", "high",
            "kid contains a URL (possible JWKS/key SSRF hint)",
            "If the verifier fetches keys based on kid/jku unchecked, SSRF or key injection is possible.",
            "Allow-list JWKS URLs (jku/x5u). Do not fetch arbitrary kid URLs.",
            evidence=kid[:200],
        ))
    if len(kid) > 256:
        findings.append(finding(
            "kid", "kid_long", "low",
            "Unusually long kid value",
            f"length={len(kid)}",
            "Cap kid length server-side.",
        ))
    # jku / x5u header params
    hdr = decoded.get("header") or {}
    for param in ("jku", "x5u", "jwk"):
        if param in hdr:
            findings.append(finding(
                "kid", f"header_{param}", "high",
                f"Header contains '{param}' parameter",
                f"{param} can point verifiers at attacker-controlled keys if not allow-listed.",
                f"Ignore untrusted {param} or pin to known JWKS endpoints.",
                evidence=str(hdr.get(param))[:200],
            ))
    return findings

def audit_unescaped(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    payload = decoded.get("payload") or {}
    if not isinstance(payload, dict) or payload.get("_jwe"):
        return findings
    bad: List[str] = []
    for k, v in payload.items():
        if isinstance(v, str) and _UNESCAPED_HTML_RE.search(v):
            bad.append(k)
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str) and _UNESCAPED_HTML_RE.search(item):
                    bad.append(k)
                    break
    if bad:
        findings.append(finding(
            "claims", "unescaped", "medium",
            "Claim values contain HTML/JS-special characters",
            "If claims are rendered into HTML/JS without encoding, XSS is possible.",
            "Always context-encode claim values at the presentation layer.",
            evidence=", ".join(sorted(set(bad))),
        ))
    else:
        findings.append(finding(
            "claims", "unescaped_ok", "pass",
            "No obvious HTML-special characters in string claims",
        ))
    return findings

def audit_header_misc(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    hdr = decoded.get("header") or {}
    typ = decoded.get("typ") or ""
    if typ and typ.upper() not in ("JWT", "JOSE"):
        findings.append(finding(
            "header", "typ_unusual", "low",
            f"Unusual typ header: {typ}",
            "Most JWTs use typ=JWT. Custom types are fine if intentional.",
            evidence=typ,
        ))
    if "crit" in hdr:
        findings.append(finding(
            "header", "crit_present", "medium",
            "crit (critical) header extensions present",
            f"crit={hdr.get('crit')!r}. Verifiers must understand and enforce these.",
            "Ensure your stack fully supports listed critical headers or reject the token.",
            evidence=str(hdr.get("crit")),
        ))
    if decoded.get("is_jwe"):
        findings.append(finding(
            "header", "jwe", "info",
            "Compact JWE detected",
            "Payload is encrypted. OJwtX lists structure but cannot decrypt without keys.",
            "Provide CEK/private key offline only in authorized labs.",
            evidence=f"enc={(decoded.get('payload') or {}).get('enc', '')}",
        ))
    if decoded.get("error"):
        findings.append(finding(
            "header", "parse_error", "critical",
            "Token parse error",
            decoded["error"],
            "Supply a well-formed compact JWT/JWS/JWE.",
        ))
    for w in decoded.get("warnings") or []:
        findings.append(finding(
            "header", "warning", "info",
            "Decode warning",
            str(w),
        ))
    return findings

def audit_weak_secret(decoded: Dict[str, Any], wordlist: Optional[Sequence[bytes]] = None,
                      progress: bool = False) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    alg = (decoded.get("alg") or "").upper()
    if alg not in _HMAC_ALGS:
        return findings
    if decoded.get("is_jwe") or decoded.get("error"):
        return findings
    secrets = list(wordlist) if wordlist is not None else load_wordlist()
    matched = crack_hs_secret(decoded, secrets, progress=progress)
    if matched is not None:
        try:
            shown = matched.decode("utf-8")
        except UnicodeDecodeError:
            shown = matched.hex()
        display = shown if shown else "(empty string)"
        findings.append(finding(
            "secret", "weak_hmac", "critical",
            "Weak / known HMAC secret cracked offline",
            f"The token signature verifies with a dictionary secret: {display!r}",
            "Rotate the signing secret immediately. Use ≥256 bits of CSPRNG entropy. "
            "Never ship tutorial defaults to production.",
            evidence=display[:120],
        ))
    else:
        findings.append(finding(
            "secret", "weak_hmac_miss", "pass",
            f"HMAC secret not found in dictionary ({len(secrets)} entries)",
            "Does not prove the secret is strong — only that it was not in this wordlist.",
        ))
    return findings

def run_audit(token: str, wordlist_path: Optional[str] = None,
              skip_crack: bool = False, progress: bool = False) -> Dict[str, Any]:
    """Full security audit of one token. Never raises."""
    decoded = decode_jwt(token)
    findings: List[Dict[str, str]] = []
    findings.extend(audit_header_misc(decoded))
    if not decoded.get("error"):
        findings.extend(audit_algorithm(decoded))
        findings.extend(audit_timing(decoded))
        findings.extend(audit_size(decoded))
        findings.extend(audit_sensitive_claims(decoded))
        findings.extend(audit_kid(decoded))
        findings.extend(audit_unescaped(decoded))
        findings.extend(analyze_required_claims(decoded))
        if not skip_crack:
            wl = load_wordlist(wordlist_path)
            findings.extend(audit_weak_secret(decoded, wl, progress=progress))
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = 100
    for f in findings:
        score -= _SEV_PENALTY.get(f["severity"], 0)
    score = max(0, min(100, score))
    return {
        "token_preview": (decoded.get("raw") or "")[:48] + ("…" if len(decoded.get("raw") or "") > 48 else ""),
        "decoded": decoded,
        "findings": findings,
        "counts": counts,
        "score": score,
        "grade": _letter(score),
        "audited_at": stamp(utc=True) + " UTC",
    }

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 50: return "E"
    return "F"

def grade_color(g: str) -> str:
    return color(g, {
        "A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN,
        "C": C.YELLOW, "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD,
    }.get(g, C.WHITE))
