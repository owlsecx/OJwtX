from __future__ import annotations

from typing import Any, Dict
import json

from .claims_analyzer import _short
from .colour_design_system import C, color
from .jwt_core import decode_jwt
from .ui_primitives import err, info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# COMPARE — DIFF TWO JWTs
# ═══════════════════════════════════════════════════════════════


def _flatten(obj: Any, prefix: str = "") -> Dict[str, str]:
    out: Dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten(v, key))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            key = f"{prefix}[{i}]"
            out.update(_flatten(v, key))
    else:
        out[prefix or "."] = json.dumps(obj, default=str) if not isinstance(obj, str) else obj
    return out

def diff_jwts(token_a: str, token_b: str) -> Dict[str, Any]:
    a = decode_jwt(token_a)
    b = decode_jwt(token_b)
    result: Dict[str, Any] = {
        "a_error": a.get("error", ""),
        "b_error": b.get("error", ""),
        "header_changes": [],
        "payload_changes": [],
        "meta": {
            "a_alg": a.get("alg"), "b_alg": b.get("alg"),
            "a_kid": a.get("kid"), "b_kid": b.get("kid"),
            "a_size": a.get("size"), "b_size": b.get("size"),
            "identical_raw": (a.get("raw") == b.get("raw")),
        },
    }
    if a.get("error") or b.get("error"):
        return result
    for section_name, key in (("header_changes", "header"), ("payload_changes", "payload")):
        fa = _flatten(a.get(key) or {})
        fb = _flatten(b.get(key) or {})
        keys = sorted(set(fa) | set(fb))
        changes = []
        for k in keys:
            va, vb = fa.get(k), fb.get(k)
            if va == vb:
                continue
            if va is None:
                changes.append({"path": k, "op": "added", "old": None, "new": vb})
            elif vb is None:
                changes.append({"path": k, "op": "removed", "old": va, "new": None})
            else:
                changes.append({"path": k, "op": "changed", "old": va, "new": vb})
        result[section_name] = changes
    return result

def render_diff(d: Dict[str, Any]) -> None:
    print_header("JWT Compare — Diff")
    if d.get("a_error") or d.get("b_error"):
        if d.get("a_error"):
            err(f"Token A: {d['a_error']}")
        if d.get("b_error"):
            err(f"Token B: {d['b_error']}")
        return
    meta = d.get("meta") or {}
    if meta.get("identical_raw"):
        ok("Tokens are byte-identical.")
        return
    info(f"A alg={meta.get('a_alg')} kid={meta.get('a_kid')} size={meta.get('a_size')}")
    info(f"B alg={meta.get('b_alg')} kid={meta.get('b_kid')} size={meta.get('b_size')}")
    for title, key in (("Header changes", "header_changes"), ("Payload changes", "payload_changes")):
        section(title)
        ch = d.get(key) or []
        if not ch:
            ok("No differences.")
            continue
        rows = []
        for c in ch:
            op = c["op"]
            op_c = {"added": C.GREEN, "removed": C.RED, "changed": C.ORANGE}.get(op, C.WHITE)
            rows.append([
                color(op.upper(), op_c),
                c["path"],
                _short(c.get("old"), 36) if c.get("old") is not None else "—",
                _short(c.get("new"), 36) if c.get("new") is not None else "—",
            ])
        table(["Op", "Path", "Old", "New"], rows)
