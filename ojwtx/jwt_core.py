from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional, Sequence, Tuple
import base64
import binascii
import hashlib
import hmac
import json

# ═══════════════════════════════════════════════════════════════
# BASE64URL + JWT CORE (stdlib only)
# ═══════════════════════════════════════════════════════════════


_HS_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

_ASYM_ALGS = frozenset({
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512", "ES256K",
    "PS256", "PS384", "PS512",
    "EdDSA",
})

_HMAC_ALGS = frozenset(_HS_ALGS.keys())
_NONE_ALGS = frozenset({"none", "None", "NONE", "nOnE"})

def b64url_encode(data: bytes) -> str:
    """RFC 7515 base64url encode without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def b64url_decode(data: str) -> bytes:
    """RFC 7515 base64url decode; tolerates missing padding."""
    s = (data or "").strip().encode("ascii", errors="ignore")
    try:
        pad = (-len(s)) % 4
        if pad:
            s += b"=" * pad
        return base64.urlsafe_b64decode(s)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"invalid base64url: {e}") from None

def _json_loads_bytes(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(f"UTF-8 decode failed: {e}") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"JSON parse failed: {e}") from None

def _pretty(obj: Any, indent: int = 2) -> str:
    try:
        return json.dumps(obj, indent=indent, ensure_ascii=False, sort_keys=False, default=str)
    except (TypeError, ValueError):
        return str(obj)

def split_jwt(token: str) -> Tuple[str, ...]:
    """Split a compact JWT/JWS into parts. Returns 2 (JWE? incomplete) or 3+ parts."""
    t = (token or "").strip().strip("'\"")
    if not t:
        raise ValueError("empty token")
    # strip Bearer prefix if present
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    parts = t.split(".")
    if len(parts) < 2:
        raise ValueError("not a JWT: expected at least 2 '.'-separated segments")
    if len(parts) > 5:
        raise ValueError(f"too many segments ({len(parts)}); max 5 for JWE")
    return tuple(parts)

def is_jwe(parts: Sequence[str]) -> bool:
    """Compact JWE has 5 segments; JWS has 3 (or 2 for unsecured)."""
    return len(parts) == 5

def decode_jwt(token: str, verify_sig: bool = False, secret: bytes = b"") -> Dict[str, Any]:
    """
    Parse a compact JWT/JWS (or detect JWE) without requiring verification.
    Returns a structured dict; never raises for soft issues — puts errors in 'error'.
    """
    result: Dict[str, Any] = {
        "raw": token.strip() if token else "",
        "parts": [],
        "header": {},
        "payload": {},
        "signature_b64": "",
        "signing_input": "",
        "alg": "",
        "kid": "",
        "typ": "",
        "cty": "",
        "is_jwe": False,
        "verified": None,
        "error": "",
        "warnings": [],
        "size": 0,
    }
    try:
        raw = (token or "").strip().strip("'\"")
        if raw.lower().startswith("bearer "):
            raw = raw[7:].strip()
        result["raw"] = raw
        result["size"] = len(raw.encode("utf-8", errors="replace"))
        parts = split_jwt(raw)
        result["parts"] = list(parts)
        result["is_jwe"] = is_jwe(parts)

        if result["is_jwe"]:
            # JWE: protected.encrypted_key.iv.ciphertext.tag
            hdr = _json_loads_bytes(b64url_decode(parts[0]))
            if not isinstance(hdr, dict):
                raise ValueError("JWE protected header is not a JSON object")
            result["header"] = hdr
            result["alg"] = str(hdr.get("alg", ""))
            result["kid"] = str(hdr.get("kid", "")) if hdr.get("kid") is not None else ""
            result["typ"] = str(hdr.get("typ", "")) if hdr.get("typ") is not None else ""
            result["cty"] = str(hdr.get("cty", "")) if hdr.get("cty") is not None else ""
            result["payload"] = {
                "_jwe": True,
                "encrypted_key_b64": parts[1],
                "iv_b64": parts[2],
                "ciphertext_b64": parts[3],
                "tag_b64": parts[4],
                "enc": hdr.get("enc", ""),
            }
            result["warnings"].append("JWE detected — payload is encrypted; content not readable offline")
            return result

        # JWS (2 or 3 parts)
        hdr_raw = b64url_decode(parts[0])
        hdr = _json_loads_bytes(hdr_raw)
        if not isinstance(hdr, dict):
            raise ValueError("JWT header is not a JSON object")
        result["header"] = hdr
        result["alg"] = str(hdr.get("alg", ""))
        result["kid"] = str(hdr.get("kid", "")) if hdr.get("kid") is not None else ""
        result["typ"] = str(hdr.get("typ", "")) if hdr.get("typ") is not None else ""
        result["cty"] = str(hdr.get("cty", "")) if hdr.get("cty") is not None else ""

        if len(parts) >= 2 and parts[1]:
            try:
                payload = _json_loads_bytes(b64url_decode(parts[1]))
                if not isinstance(payload, dict):
                    result["payload"] = {"_non_object": payload}
                    result["warnings"].append("payload is not a JSON object")
                else:
                    result["payload"] = payload
            except ValueError as e:
                result["payload"] = {"_raw_b64": parts[1], "_decode_error": str(e)}
                result["warnings"].append(f"payload decode issue: {e}")
        else:
            result["payload"] = {}
            result["warnings"].append("empty payload segment")

        if len(parts) >= 3:
            result["signature_b64"] = parts[2]
            result["signing_input"] = parts[0] + "." + parts[1]
        else:
            result["signature_b64"] = ""
            result["signing_input"] = parts[0] + "." + (parts[1] if len(parts) > 1 else "")
            result["warnings"].append("unsecured JWT (no signature segment)")

        if verify_sig and secret is not None:
            result["verified"] = verify_hmac(result, secret)

    except Exception as e:  # noqa: BLE001 — never crash the auditor
        result["error"] = str(e)
    return result

def verify_hmac(decoded: Dict[str, Any], secret: bytes) -> Optional[bool]:
    """Verify HS256/384/512 signature. Returns True/False, or None if not applicable."""
    alg = (decoded.get("alg") or "").upper()
    if alg not in _HS_ALGS:
        return None
    if decoded.get("is_jwe"):
        return None
    sig_b64 = decoded.get("signature_b64") or ""
    signing_input = (decoded.get("signing_input") or "").encode("ascii")
    if not sig_b64 or not signing_input:
        return False
    try:
        expected_sig = b64url_decode(sig_b64)
    except ValueError:
        return False
    digestmod = _HS_ALGS[alg]
    mac = hmac.new(secret, signing_input, digestmod).digest()
    return hmac.compare_digest(mac, expected_sig)

def sign_hs(header: Dict[str, Any], payload: Dict[str, Any], secret: bytes,
            alg: str = "HS256") -> str:
    """Create a compact JWS with HMAC-SHA*. Lab-only forge helper."""
    alg_u = alg.upper()
    if alg_u not in _HS_ALGS:
        raise ValueError(f"unsupported HMAC alg for forge: {alg} (use HS256/HS384/HS512)")
    hdr = dict(header)
    hdr["alg"] = alg_u
    if "typ" not in hdr:
        hdr["typ"] = "JWT"
    h_b64 = b64url_encode(json.dumps(hdr, separators=(",", ":"), sort_keys=False).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=False).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    mac = hmac.new(secret, signing_input, _HS_ALGS[alg_u]).digest()
    return f"{h_b64}.{p_b64}.{b64url_encode(mac)}"

def claim_time_human(ts: Any) -> str:
    """Format a NumericDate claim as local + UTC strings."""
    try:
        n = int(ts)
    except (TypeError, ValueError):
        return str(ts)
    try:
        utc = datetime.fromtimestamp(n, tz=timezone.utc)
        local = utc.astimezone()
        return f"{n}  ({local.strftime('%Y-%m-%d %H:%M:%S %Z')} / {utc.strftime('%Y-%m-%d %H:%M:%S UTC')})"
    except (OSError, OverflowError, ValueError):
        return str(n)
