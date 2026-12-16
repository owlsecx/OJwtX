from __future__ import annotations

from typing import Any, Dict, List
import json

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import finding
from .jwt_core import claim_time_human
from .ui_primitives import info, section, table, warn

# ═══════════════════════════════════════════════════════════════
# CLAIMS ANALYZER
# ═══════════════════════════════════════════════════════════════


def analyze_required_claims(decoded: Dict[str, Any]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    payload = decoded.get("payload") or {}
    if not isinstance(payload, dict) or payload.get("_jwe"):
        return findings
    checks = [
        ("iss", CONFIG.get("require_iss", True), "Issuer (iss)"),
        ("aud", CONFIG.get("require_aud", True), "Audience (aud)"),
        ("sub", CONFIG.get("require_sub", True), "Subject (sub)"),
        ("exp", CONFIG.get("require_exp", True), "Expiration (exp)"),
    ]
    for key, required, label in checks:
        if not required:
            continue
        if key not in payload or payload.get(key) in (None, "", []):
            findings.append(finding(
                "required", f"missing_{key}", "medium",
                f"Missing required claim: {label}",
                f"Config requires '{key}' but it is absent or empty.",
                f"Include a meaningful '{key}' claim at issuance.",
            ))
        else:
            findings.append(finding(
                "required", f"has_{key}", "pass",
                f"Required claim present: {label}",
                f"{key}={_short(payload.get(key))}",
            ))
    for key in CONFIG.get("custom_required") or []:
        key = str(key)
        if key not in payload or payload.get(key) in (None, "", []):
            findings.append(finding(
                "required", f"missing_custom_{key}", "medium",
                f"Missing custom required claim: {key}",
                "Configured in custom_required.",
                f"Add '{key}' to issued tokens or remove it from config.",
            ))
        else:
            findings.append(finding(
                "required", f"has_custom_{key}", "pass",
                f"Custom required claim present: {key}",
                f"{key}={_short(payload.get(key))}",
            ))
    return findings

def _short(v: Any, n: int = 60) -> str:
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= n else s[: n - 1] + "…"

def render_claims_report(decoded: Dict[str, Any]) -> None:
    section("Header")
    hdr = decoded.get("header") or {}
    rows = [[color(str(k), C.CYAN), _short(v, 80)] for k, v in hdr.items()]
    if rows:
        table(["Claim", "Value"], rows)
    else:
        warn("No header claims.")
    section("Payload")
    payload = decoded.get("payload") or {}
    if payload.get("_jwe"):
        info("Encrypted JWE payload — structural fields only:")
        rows = [[color(str(k), C.CYAN), _short(v, 80)] for k, v in payload.items()]
        table(["Field", "Value"], rows)
    else:
        rows = []
        for k, v in payload.items():
            if k in ("exp", "nbf", "iat") and not isinstance(v, (dict, list)):
                val = claim_time_human(v)
            else:
                val = _short(v, 80)
            rows.append([color(str(k), C.CYAN), val])
        if rows:
            table(["Claim", "Value"], rows)
        else:
            warn("Empty payload.")
    section("Meta")
    info(f"alg={decoded.get('alg') or '—'}  kid={decoded.get('kid') or '—'}  "
         f"typ={decoded.get('typ') or '—'}  cty={decoded.get('cty') or '—'}  "
         f"size={decoded.get('size', 0)}B  jwe={decoded.get('is_jwe')}")
