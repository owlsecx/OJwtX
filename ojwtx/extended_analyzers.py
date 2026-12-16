from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import hashlib
import json

from .audit_engine import grade_color, run_audit
from .claims_analyzer import _short
from .colour_design_system import C, color
from .config import _WORDLIST_DIR
from .exports import offer_clipboard
from .finding_model import SEVERITIES, finding, sev_label
from .interactive_modules import _remember
from .jwt_core import b64url_decode, decode_jwt, verify_hmac
from .main_menu import _DISPATCH, _MENU_ITEMS
from .render import _ask_token
from .ui_primitives import ask, err, hint, info, menu_choice, ok, print_header, section, warn, wrap_print
from .weak_secrets import _BUILTIN_WEAK_SECRETS
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# EXTENDED ANALYZERS & REPORT HELPERS
# ═══════════════════════════════════════════════════════════════


def describe_alg(alg: str) -> str:
    """Human description of a JOSE alg identifier."""
    a = (alg or "").strip()
    catalog = {
        "none": "No digital signature or MAC performed",
        "HS256": "HMAC using SHA-256",
        "HS384": "HMAC using SHA-384",
        "HS512": "HMAC using SHA-512",
        "RS256": "RSASSA-PKCS1-v1_5 using SHA-256",
        "RS384": "RSASSA-PKCS1-v1_5 using SHA-384",
        "RS512": "RSASSA-PKCS1-v1_5 using SHA-512",
        "ES256": "ECDSA using P-256 and SHA-256",
        "ES384": "ECDSA using P-384 and SHA-384",
        "ES512": "ECDSA using P-521 and SHA-512",
        "ES256K": "ECDSA using secp256k1 and SHA-256",
        "PS256": "RSASSA-PSS using SHA-256 and MGF1",
        "PS384": "RSASSA-PSS using SHA-384 and MGF1",
        "PS512": "RSASSA-PSS using SHA-512 and MGF1",
        "EdDSA": "Edwards-curve Digital Signature Algorithm",
        "A128KW": "AES Key Wrap with 128-bit key",
        "A256KW": "AES Key Wrap with 256-bit key",
        "dir": "Direct use of a shared symmetric key",
        "RSA-OAEP": "RSAES OAEP using default parameters",
        "RSA1_5": "RSAES-PKCS1-v1_5 (legacy)",
        "A128GCM": "AES GCM using 128-bit key",
        "A256GCM": "AES GCM using 256-bit key",
    }
    return catalog.get(a, catalog.get(a.upper(), "Unknown / non-standard algorithm"))

def score_bar(score: float, width: int = 24) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    bar = "█" * filled + "░" * (width - filled)
    if score >= 90:
        clr = C.GREEN
    elif score >= 70:
        clr = C.CYAN
    elif score >= 50:
        clr = C.YELLOW
    else:
        clr = C.RED
    return color(bar, clr)

def top_issues(report: Dict[str, Any], n: int = 8) -> List[Dict[str, str]]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    items = [f for f in (report.get("findings") or []) if f.get("severity") not in ("pass",)]
    items.sort(key=lambda f: order.get(f.get("severity", "info"), 99))
    return items[:n]

def render_top_actions(report: Dict[str, Any], n: int = 5) -> None:
    tops = top_issues(report, n=n)
    if not tops:
        ok("No actionable issues.")
        return
    section("Top Priority Actions")
    for i, f in enumerate(tops, 1):
        if f.get("severity") in ("pass",):
            continue
        print(f"  │ {i}. {sev_label(f['severity'])} {f['title']}")
        if f.get("fix"):
            wrap_print(f["fix"], indent=10, clr=C.CYAN)

def analyze_roles_and_scopes(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    """Heuristic review of role/scope/permission claims."""
    findings: List[Dict[str, str]] = []
    payload = decoded.get("payload") or {}
    if not isinstance(payload, dict) or payload.get("_jwe"):
        return findings
    interesting = ("role", "roles", "scope", "scopes", "permissions", "perms",
                   "authorities", "groups", "grp", "admin", "is_admin", "isAdmin")
    present = {k: payload[k] for k in payload if str(k).lower() in interesting
               or any(x in str(k).lower() for x in ("role", "scope", "perm", "admin", "group"))}
    if not present:
        findings.append(finding(
            "authz", "no_roles", "info",
            "No obvious role/scope claims found",
            "Authorization may be resolved server-side — that can be fine.",
        ))
        return findings
    for k, v in present.items():
        text = json.dumps(v, default=str).lower()
        findings.append(finding(
            "authz", f"claim_{k}", "info",
            f"Authorization-related claim: {k}",
            f"value={_short(v, 100)}",
        ))
        if any(x in text for x in ("admin", "root", "superuser", "sudo", "*")):
            findings.append(finding(
                "authz", f"priv_{k}", "medium",
                f"Privileged-looking value in '{k}'",
                "Confirm the issuer intentionally grants elevated rights. "
                "Forged tokens with elevated roles are a common finding when secrets are weak.",
                "Bind roles to server-side lookups where possible; keep HMAC secrets strong.",
                evidence=f"{k}={_short(v, 80)}",
            ))
    return findings

def analyze_issuer_audience(decoded: Dict[str, Any],
                            expect_iss: str = "", expect_aud: str = "") -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    payload = decoded.get("payload") or {}
    if not isinstance(payload, dict) or payload.get("_jwe"):
        return findings
    iss = payload.get("iss")
    aud = payload.get("aud")
    if expect_iss:
        if iss is None:
            findings.append(finding(
                "required", "iss_mismatch_missing", "high",
                "Expected iss but claim missing",
                f"expected={expect_iss!r}",
            ))
        elif str(iss) != expect_iss:
            findings.append(finding(
                "required", "iss_mismatch", "high",
                "Issuer mismatch",
                f"got={iss!r} expected={expect_iss!r}",
                "Reject tokens from unexpected issuers.",
            ))
        else:
            findings.append(finding(
                "required", "iss_match", "pass",
                "Issuer matches expected value",
                expect_iss,
            ))
    if expect_aud:
        aud_ok = False
        if isinstance(aud, list):
            aud_ok = expect_aud in [str(x) for x in aud]
        elif aud is not None:
            aud_ok = str(aud) == expect_aud
        if aud is None:
            findings.append(finding(
                "required", "aud_mismatch_missing", "high",
                "Expected aud but claim missing",
                f"expected={expect_aud!r}",
            ))
        elif not aud_ok:
            findings.append(finding(
                "required", "aud_mismatch", "high",
                "Audience mismatch",
                f"got={aud!r} expected={expect_aud!r}",
                "Reject tokens not intended for this audience.",
            ))
        else:
            findings.append(finding(
                "required", "aud_match", "pass",
                "Audience matches expected value",
                expect_aud,
            ))
    return findings

def decode_part_preview(part_b64: str, max_len: int = 200) -> str:
    try:
        raw = b64url_decode(part_b64)
        text = raw.decode("utf-8", errors="replace")
        return text if len(text) <= max_len else text[:max_len] + "…"
    except ValueError as e:
        return f"<decode error: {e}>"

def token_fingerprint(token: str) -> str:
    """Stable short fingerprint of a raw token (SHA-256 hex prefix)."""
    h = hashlib.sha256((token or "").encode("utf-8", errors="replace")).hexdigest()
    return h[:16]

def build_summary_card(report: Dict[str, Any]) -> str:
    dec = report.get("decoded") or {}
    lines = [
        f"OJwtX summary  grade={report.get('grade')} score={report.get('score')}",
        f"alg={dec.get('alg')} kid={dec.get('kid')} typ={dec.get('typ')}",
        f"preview={report.get('token_preview')}",
        f"fp={token_fingerprint(dec.get('raw') or '')}",
    ]
    for f in top_issues(report, 5):
        lines.append(f"[{f['severity']}] {f['title']}")
    return "\n".join(lines)

def export_builtin_wordlist(path: Path) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(_BUILTIN_WEAK_SECRETS) + "\n", encoding="utf-8")
        return True
    except OSError as e:
        err(f"Cannot write wordlist: {e}")
        return False

def module_wordlist() -> None:
    print_header("Weak-Secret Wordlist Tools")
    ch = menu_choice({
        "1": f"Show built-in count ({len(_BUILTIN_WEAK_SECRETS)})",
        "2": "Export built-in wordlist to ~/OJwtX/wordlists/",
        "3": "Test a secret string against last audited token",
        "B": "Back",
    }, "Choose")
    if ch == "1":
        info(f"{len(_BUILTIN_WEAK_SECRETS)} built-in secrets")
        hint("First 20 entries:")
        for s in _BUILTIN_WEAK_SECRETS[:20]:
            print(f"  │ {s!r}")
    elif ch == "2":
        _WORDLIST_DIR.mkdir(parents=True, exist_ok=True)
        target = _WORDLIST_DIR / "ojwtx-builtin-secrets.txt"
        if export_builtin_wordlist(target):
            ok(f"Wrote {target}")
    elif ch == "3":
        if not state._LAST_TOKEN:
            warn("No token in session — run Audit first.")
            return
        sec = ask("Secret to test")
        decoded = decode_jwt(state._LAST_TOKEN)
        res = verify_hmac(decoded, sec.encode("utf-8"))
        if res is True:
            err("MATCH — this secret verifies the token signature!")
        elif res is False:
            ok("No match — signature does not verify with that secret.")
        else:
            warn("Not an HS* token — cannot test.")

def module_quick_grade() -> None:
    print_header("Quick Grade")
    tok = _ask_token()
    if not tok:
        err("No token."); return
    rep = run_audit(tok, skip_crack=False, progress=True)
    _remember(rep, tok)
    print()
    print(f"  {grade_color(rep.get('grade', '?'))}  "
          f"{score_bar(float(rep.get('score', 0)))}  "
          f"{rep.get('score', 0)}/100")
    print()
    info(describe_alg(str((rep.get("decoded") or {}).get("alg") or "")))
    render_top_actions(rep)
    offer_clipboard(build_summary_card(rep))

# Register extras into dispatch (late binding ok — dict is mutable)
_DISPATCH["W"] = module_wordlist
_DISPATCH["G"] = module_quick_grade
_MENU_ITEMS.insert(-4, ("G", C.GREEN, "Quick Grade", "score + top actions"))
_MENU_ITEMS.insert(-4, ("W", C.YELLOW, "Wordlist Tools", "export / test secrets"))
