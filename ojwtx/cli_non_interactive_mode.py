from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import argparse
import json
import sys

from .identity_constants import __version__
from .audit_engine import _letter, run_audit
from .batch_bearer import read_token_list, render_batch_summary, run_batch_audit
from .colour_design_system import C, color
from .compare import diff_jwts, render_diff
from .config import CONFIG
from .exports import findings_to_csv, findings_to_json, findings_to_txt
from .extended_analyzers import analyze_issuer_audience, analyze_roles_and_scopes, describe_alg, export_builtin_wordlist, render_top_actions
from .finding_model import SEVERITIES, _SEV_PENALTY
from .forge import _ETHICAL_BANNER, forge_blank, load_secret_input
from .jwks import load_jwks, render_jwks, summarize_jwk
from .jwt_core import decode_jwt, verify_hmac
from .render import render_audit_report, render_decode
from .ui_primitives import info
from .weak_secrets import _BUILTIN_WEAK_SECRETS

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OJwtX --decode eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig
  OJwtX --audit TOKEN
  OJwtX --audit TOKEN --secret /path/wordlist.txt
  OJwtX --batch tokens.txt --format json -o out.json
  OJwtX --jwks https://example.com/.well-known/jwks.json
  OJwtX --jwks ./jwks.json
  OJwtX --compare TOKEN_A TOKEN_B
  OJwtX --verify TOKEN --key 'my-secret'
  OJwtX --forge-blank --key secret --claims '{"sub":"lab"}'
  OJwtX --version
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt_reports(reports: List[Dict[str, Any]], fmt: str) -> str:
    return {
        "json": findings_to_json,
        "csv": findings_to_csv,
    }.get(fmt, findings_to_txt)(reports)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OJwtX",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OJwtX — JWT / JWS / JWE security auditor (OWL OS Professional Edition)",
    )
    parser.add_argument("--decode", metavar="TOKEN", help="decode token without verifying")
    parser.add_argument("--audit", metavar="TOKEN", help="full security audit of TOKEN")
    parser.add_argument("--batch", metavar="FILE", help="audit tokens from FILE")
    parser.add_argument("--secret", metavar="WORDLIST", help="extra wordlist for HS* crack")
    parser.add_argument("--jwks", metavar="URL|FILE", help="fetch or open a JWKS and list keys")
    parser.add_argument("--compare", nargs=2, metavar=("A", "B"), help="diff two JWTs")
    parser.add_argument("--verify", metavar="TOKEN", help="verify HS* signature with --key")
    parser.add_argument("--key", metavar="SECRET", help="HMAC secret text or @file")
    parser.add_argument("--forge-blank", action="store_true",
                        help="LAB: create HS* JWT (requires --key and --claims)")
    parser.add_argument("--claims", metavar="JSON", help="claims JSON for --forge-blank")
    parser.add_argument("--alg", default="HS256", help="alg for forge (default HS256)")
    parser.add_argument("--expect-iss", default="", help="expected iss during audit")
    parser.add_argument("--expect-aud", default="", help="expected aud during audit")
    parser.add_argument("--skip-crack", action="store_true", help="skip weak-secret dictionary")
    parser.add_argument("--no-pass", action="store_true", help="hide passed checks")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--format", choices=["txt", "csv", "json"], help="report format")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--timeout", type=float, help="network timeout seconds")
    parser.add_argument("--export-wordlist", metavar="FILE",
                        help="write built-in weak secrets to FILE and exit")
    parser.add_argument("--version", action="version",
                        version=f"OJwtX {__version__} — Professional Edition")
    args = parser.parse_args(argv)

    if args.timeout is not None:
        if not 1.0 <= args.timeout <= 120:
            parser.error("--timeout must be between 1 and 120")
        CONFIG["timeout"] = float(args.timeout)

    fmt = "json" if args.json else (args.format or "txt")

    if args.export_wordlist:
        p = Path(args.export_wordlist).expanduser()
        if export_builtin_wordlist(p):
            print(f"[+] wordlist written: {p} ({len(_BUILTIN_WEAK_SECRETS)} entries)")
            return 0
        return 1

    # ── JWKS ──
    if args.jwks:
        jwks = load_jwks(args.jwks)
        if fmt == "json":
            payload = {"source": jwks.get("source"), "error": jwks.get("error"),
                       "keys": [summarize_jwk(k) if isinstance(k, dict) else {"raw": str(k)}
                                for k in (jwks.get("keys") or [])]}
            return _emit(json.dumps(payload, indent=2), args.output)
        if jwks.get("error"):
            print(f"[ERROR] {jwks['error']}", file=sys.stderr)
            return 1
        render_jwks(jwks)
        return 0

    # ── compare ──
    if args.compare:
        d = diff_jwts(args.compare[0], args.compare[1])
        if fmt == "json":
            return _emit(json.dumps(d, indent=2, default=str), args.output)
        render_diff(d)
        return 0

    # ── forge blank (lab) ──
    if args.forge_blank:
        print(color(_ETHICAL_BANNER, C.ORANGE), file=sys.stderr)
        if not args.key:
            print("[ERROR] --forge-blank requires --key", file=sys.stderr); return 1
        if not args.claims:
            print("[ERROR] --forge-blank requires --claims JSON", file=sys.stderr); return 1
        try:
            secret = load_secret_input(args.key)
            claims = json.loads(args.claims)
            if not isinstance(claims, dict):
                raise ValueError("claims must be a JSON object")
            tok = forge_blank(secret, claims, alg=args.alg)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        return _emit(tok + "\n", args.output)

    # ── verify ──
    if args.verify:
        if not args.key:
            print("[ERROR] --verify requires --key", file=sys.stderr); return 1
        decoded = decode_jwt(args.verify)
        if decoded.get("error"):
            print(f"[ERROR] {decoded['error']}", file=sys.stderr); return 1
        try:
            secret = load_secret_input(args.key)
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        res = verify_hmac(decoded, secret)
        if fmt == "json":
            return _emit(json.dumps({"alg": decoded.get("alg"), "valid": res}, indent=2), args.output)
        if res is True:
            print("[+] VALID")
            return 0
        if res is False:
            print("[-] INVALID")
            return 2
        print("[!] N/A (not HS*)")
        return 3

    # ── decode ──
    if args.decode:
        decoded = decode_jwt(args.decode)
        if fmt == "json":
            return _emit(json.dumps({
                "header": decoded.get("header"),
                "payload": decoded.get("payload"),
                "alg": decoded.get("alg"),
                "kid": decoded.get("kid"),
                "typ": decoded.get("typ"),
                "cty": decoded.get("cty"),
                "is_jwe": decoded.get("is_jwe"),
                "error": decoded.get("error"),
                "warnings": decoded.get("warnings"),
                "alg_description": describe_alg(str(decoded.get("alg") or "")),
            }, indent=2, default=str), args.output)
        render_decode(decoded)
        if decoded.get("alg"):
            info(describe_alg(str(decoded.get("alg"))))
        return 1 if decoded.get("error") else 0

    # ── batch ──
    if args.batch:
        try:
            tokens = read_token_list(args.batch)
        except (OSError, FileNotFoundError) as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if not tokens:
            print("[ERROR] no tokens in file", file=sys.stderr); return 1
        reps = run_batch_audit(
            tokens, wordlist_path=args.secret, skip_crack=args.skip_crack,
            live=sys.stderr.isatty() and fmt == "txt" and not args.output,
        )
        if args.output or fmt != "txt":
            return _emit(_fmt_reports(reps, fmt), args.output)
        render_batch_summary(reps)
        return 0

    # ── audit ──
    if args.audit:
        rep = run_audit(
            args.audit, wordlist_path=args.secret,
            skip_crack=args.skip_crack, progress=False,
        )
        extra: List[Dict[str, str]] = []
        if args.expect_iss or args.expect_aud:
            extra.extend(analyze_issuer_audience(
                rep.get("decoded") or {}, args.expect_iss, args.expect_aud))
        extra.extend(analyze_roles_and_scopes(rep.get("decoded") or {}))
        if extra:
            rep["findings"] = list(rep.get("findings") or []) + extra
            # recompute light score
            score = 100
            counts = {s: 0 for s in SEVERITIES}
            for f in rep["findings"]:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
                score -= _SEV_PENALTY.get(f["severity"], 0)
            rep["counts"] = counts
            rep["score"] = max(0, min(100, score))
            rep["grade"] = _letter(rep["score"])
        if args.output or fmt != "txt":
            return _emit(_fmt_reports([rep], fmt), args.output)
        render_audit_report(rep, show_pass=not args.no_pass)
        render_top_actions(rep)
        # exit codes for CI: 2 if critical/high
        c = rep.get("counts") or {}
        if c.get("critical", 0) or c.get("high", 0):
            return 2
        return 0

    # no action → help
    parser.print_help()
    return 0
