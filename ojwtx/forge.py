from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from .audit_engine import _now_ts
from .colour_design_system import C, color
from .jwt_core import _HMAC_ALGS, decode_jwt, sign_hs
from .ui_primitives import confirm, warn

# ═══════════════════════════════════════════════════════════════
# FORGE HELPERS (LAB-ONLY — ETHICAL USE)
# ═══════════════════════════════════════════════════════════════


_ETHICAL_BANNER = """
  ╔══════════════════════════════════════════════════════════════╗
  ║  LAB-ONLY FORGE HELPERS — AUTHORIZED TESTING ONLY            ║
  ║  Use solely on tokens/systems you own or have written        ║
  ║  permission to assess. Never exfiltrate secrets or forged    ║
  ║  tokens to third parties. OJwtX performs NO network send     ║
  ║  of forged material. Misuse may be illegal.                  ║
  ╚══════════════════════════════════════════════════════════════╝
"""

def ethical_notice(interactive: bool = True) -> bool:
    print(color(_ETHICAL_BANNER, C.ORANGE))
    if not interactive:
        return True
    return confirm("I confirm authorized lab use only", default=False)

def forge_from_token(token: str, secret: bytes, claim_patches: Dict[str, Any],
                     alg: Optional[str] = None, header_patches: Optional[Dict[str, Any]] = None,
                     strip_claims: Optional[Sequence[str]] = None) -> str:
    """Rebuild an HS* JWT with modified claims using a user-supplied secret."""
    decoded = decode_jwt(token)
    if decoded.get("error"):
        raise ValueError(decoded["error"])
    if decoded.get("is_jwe"):
        raise ValueError("Cannot forge JWE in stdlib mode")
    hdr = dict(decoded.get("header") or {})
    payload = dict(decoded.get("payload") or {})
    if "_non_object" in payload or "_raw_b64" in payload:
        raise ValueError("Payload is not a JSON object — cannot patch")
    if header_patches:
        hdr.update(header_patches)
    if strip_claims:
        for k in strip_claims:
            payload.pop(k, None)
    payload.update(claim_patches or {})
    use_alg = (alg or hdr.get("alg") or "HS256")
    if str(use_alg).upper() not in _HMAC_ALGS:
        # force HS256 for lab forge when original was RS*/none
        use_alg = "HS256"
        hdr["alg"] = use_alg
        warn(f"Original alg not HMAC — forging with {use_alg} (lab alg-confusion simulation).")
    return sign_hs(hdr, payload, secret, alg=str(use_alg))

def forge_blank(secret: bytes, claims: Dict[str, Any], alg: str = "HS256",
                extra_header: Optional[Dict[str, Any]] = None) -> str:
    hdr = {"alg": alg.upper(), "typ": "JWT"}
    if extra_header:
        hdr.update(extra_header)
    payload = dict(claims)
    if "iat" not in payload:
        payload["iat"] = _now_ts()
    if "exp" not in payload:
        payload["exp"] = _now_ts() + 3600
    return sign_hs(hdr, payload, secret, alg=alg)

def load_secret_input(raw: str) -> bytes:
    """Load secret from literal text or @file / file: path."""
    s = (raw or "").strip()
    if not s:
        return b""
    if s.startswith("@") or s.startswith("file:"):
        path = s[1:] if s.startswith("@") else s[5:]
        p = Path(path.strip().strip("'\"")).expanduser()
        data = p.read_bytes()
        # trim single trailing newline if present (common in key files)
        if data.endswith(b"\n"):
            data = data[:-1]
        if data.endswith(b"\r"):
            data = data[:-1]
        return data
    return s.encode("utf-8")
