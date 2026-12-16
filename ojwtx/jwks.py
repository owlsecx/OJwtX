from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional, Tuple
import json
import re
import socket
import urllib.error
import urllib.request

from .identity_constants import __version__, __website__
from .config import CONFIG
from .ui_primitives import err, hint, ok, print_header, table

# ═══════════════════════════════════════════════════════════════
# JWKS FETCH + OFFLINE FILE
# ═══════════════════════════════════════════════════════════════


def fetch_url(url: str, timeout: Optional[float] = None) -> Tuple[int, bytes, str]:
    """HTTP GET with timeout. Returns (status, body, error_string)."""
    timeout = float(timeout if timeout is not None else CONFIG.get("timeout", 8.0))
    timeout = max(1.0, min(60.0, timeout))
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": f"OJwtX/{__version__} (+https://{__website__})",
                "Accept": "application/json, application/jwk-set+json, */*",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2_000_000)
            return int(resp.status), body, ""
    except urllib.error.HTTPError as e:
        try:
            body = e.read(200_000)
        except Exception:
            body = b""
        return int(getattr(e, "code", 0) or 0), body, f"HTTP error: {e}"
    except urllib.error.URLError as e:
        return 0, b"", f"URL error: {e.reason if hasattr(e, 'reason') else e}"
    except socket.timeout:
        return 0, b"", f"timeout after {timeout}s"
    except Exception as e:  # noqa: BLE001
        return 0, b"", f"fetch failed: {e}"

def load_jwks(source: str) -> Dict[str, Any]:
    """
    Load a JWKS from a URL or local file path.
    Returns {"keys": [...], "source": ..., "error": ...}.
    """
    out: Dict[str, Any] = {"keys": [], "source": source, "error": "", "raw": None}
    src = (source or "").strip().strip("'\"")
    if not src:
        out["error"] = "empty JWKS source"
        return out
    data: bytes
    if re.match(r"^https?://", src, re.I):
        status, data, err_s = fetch_url(src)
        if err_s and not data:
            out["error"] = err_s
            return out
        if status and status >= 400 and not data:
            out["error"] = err_s or f"HTTP {status}"
            return out
    else:
        p = Path(src).expanduser()
        try:
            data = p.read_bytes()
        except OSError as e:
            out["error"] = f"cannot read file: {e}"
            return out
    try:
        text = data.decode("utf-8")
        obj = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        out["error"] = f"JWKS JSON parse failed: {e}"
        return out
    out["raw"] = obj
    if isinstance(obj, dict) and isinstance(obj.get("keys"), list):
        out["keys"] = obj["keys"]
    elif isinstance(obj, list):
        out["keys"] = obj
    elif isinstance(obj, dict) and ("kty" in obj or "n" in obj or "k" in obj):
        out["keys"] = [obj]
    else:
        out["error"] = "unrecognised JWKS shape (expected {keys:[...]} )"
    return out

def summarize_jwk(jwk: Dict[str, Any]) -> Dict[str, str]:
    return {
        "kty": str(jwk.get("kty", "")),
        "kid": str(jwk.get("kid", "")),
        "alg": str(jwk.get("alg", "")),
        "use": str(jwk.get("use", "")),
        "crv": str(jwk.get("crv", "")),
        "has_n": "yes" if "n" in jwk else "no",
        "has_k": "yes" if "k" in jwk else "no",
        "has_x5c": "yes" if "x5c" in jwk else "no",
    }

def render_jwks(jwks: Dict[str, Any]) -> None:
    print_header(f"JWKS — {jwks.get('source', '')}")
    if jwks.get("error"):
        err(jwks["error"])
        return
    keys = jwks.get("keys") or []
    ok(f"{len(keys)} key(s)")
    rows = []
    for i, k in enumerate(keys, 1):
        if not isinstance(k, dict):
            rows.append([str(i), "?", "?", "?", "invalid entry"])
            continue
        s = summarize_jwk(k)
        rows.append([str(i), s["kty"], s["kid"] or "—", s["alg"] or "—",
                     f"use={s['use'] or '—'} crv={s['crv'] or '—'} n={s['has_n']} k={s['has_k']}"])
    if rows:
        table(["#", "kty", "kid", "alg", "details"], rows)
    # match against last decoded kid if any
    hint("Use kid values above to correlate with JWT header kid.")
