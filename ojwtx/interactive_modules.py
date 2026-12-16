from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
import json

from .identity_constants import __author__, __version__, __website__
from .audit_engine import audit_sensitive_claims, audit_timing, run_audit
from .batch_bearer import extract_tokens_from_text, read_token_list, render_batch_summary, run_batch_audit
from .claims_analyzer import analyze_required_claims, render_claims_report
from .colour_design_system import C, color
from .compare import diff_jwts, render_diff
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .exports import findings_to_txt, offer_clipboard, offer_export, offer_save
from .forge import ethical_notice, forge_blank, forge_from_token, load_secret_input
from .jwks import load_jwks, render_jwks
from .jwt_core import _HMAC_ALGS, _pretty, decode_jwt, verify_hmac
from .render import _ask_token, render_audit_report, render_decode, render_findings
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, warn, wrap_print
from .weak_secrets import _BUILTIN_WEAK_SECRETS
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


def _remember(rep: Dict[str, Any], token: str = "") -> None:
    state._LAST_REPORT = rep
    if token:
        state._LAST_TOKEN = token

def module_decode() -> None:
    print_header("Decode JWT — no verification")
    tok = _ask_token()
    if not tok:
        err("No token."); return
    decoded = decode_jwt(tok)
    render_decode(decoded)
    pretty = _pretty({"header": decoded.get("header"), "payload": decoded.get("payload"),
                      "alg": decoded.get("alg"), "kid": decoded.get("kid")})
    offer_clipboard(pretty)
    offer_save(pretty, f"ojwtx-decode-{datetime.now():%Y%m%d-%H%M%S}.json")
    _remember({"decoded": decoded, "findings": [], "grade": "—", "score": 0,
               "token_preview": tok[:48]}, tok)

def module_audit() -> None:
    print_header("Security Audit")
    tok = _ask_token()
    if not tok:
        err("No token."); return
    wl = ask("Optional extra wordlist path (blank = built-in only)", "")
    skip = not confirm("Run weak-secret dictionary test?", default=True)
    info("Auditing…")
    rep = run_audit(tok, wordlist_path=wl or None, skip_crack=skip, progress=True)
    _remember(rep, tok)
    render_audit_report(rep)
    # show decoded claims briefly
    if not (rep.get("decoded") or {}).get("error"):
        section("Claims snapshot")
        render_claims_report(rep["decoded"])
    offer_export([rep], label="audit")
    offer_clipboard(findings_to_txt([rep]))

def module_claims() -> None:
    print_header("Claims Analyzer")
    tok = _ask_token()
    if not tok:
        err("No token."); return
    decoded = decode_jwt(tok)
    if decoded.get("error"):
        err(decoded["error"]); return
    render_claims_report(decoded)
    findings = analyze_required_claims(decoded)
    findings.extend(audit_sensitive_claims(decoded))
    findings.extend(audit_timing(decoded))
    section("Claim checks")
    render_findings(findings)
    rep = {
        "token_preview": tok[:48], "decoded": decoded, "findings": findings,
        "counts": {}, "score": 0, "grade": "—",
    }
    _remember(rep, tok)
    offer_export([rep], label="claims")

def module_compare() -> None:
    print_header("Compare Two JWTs")
    a = _ask_token("Token A")
    if not a:
        err("No token A."); return
    b = _ask_token("Token B")
    if not b:
        err("No token B."); return
    d = diff_jwts(a, b)
    render_diff(d)
    offer_save(json.dumps(d, indent=2, default=str),
               f"ojwtx-diff-{datetime.now():%Y%m%d-%H%M%S}.json")
    offer_clipboard(json.dumps(d, indent=2, default=str))

def module_forge() -> None:
    print_header("Forge Helpers — LAB ONLY")
    if not ethical_notice(interactive=True):
        warn("Aborted — ethical confirmation required.")
        return
    ch = menu_choice({
        "1": "Patch claims on an existing JWT (HS* re-sign)",
        "2": "Create a blank HS* JWT from scratch",
        "3": "Simulate alg confusion (force HS256 with supplied secret)",
        "B": "Back",
    }, "Choose")
    if ch in (None, "B"):
        return
    secret_raw = ask("HMAC secret (text, or @/path/to/keyfile)")
    try:
        secret = load_secret_input(secret_raw)
    except OSError as e:
        err(f"Cannot load secret: {e}"); return
    if ch == "2":
        claims_json = ask("Claims JSON", '{"sub":"lab-user","role":"tester"}')
        try:
            claims = json.loads(claims_json)
            if not isinstance(claims, dict):
                raise ValueError("claims must be a JSON object")
        except (json.JSONDecodeError, ValueError) as e:
            err(f"Invalid claims JSON: {e}"); return
        alg = ask("Algorithm", "HS256").upper() or "HS256"
        try:
            tok = forge_blank(secret, claims, alg=alg)
        except ValueError as e:
            err(str(e)); return
        ok("Forged token:")
        print(f"  {color(tok, C.GREEN)}")
        offer_clipboard(tok)
        offer_save(tok + "\n", f"ojwtx-forged-{datetime.now():%Y%m%d-%H%M%S}.jwt")
        return
    tok = _ask_token("Base token to modify")
    if not tok:
        err("No token."); return
    patches_raw = ask("Claim patches JSON (e.g. {\"role\":\"admin\"})", "{}")
    try:
        patches = json.loads(patches_raw)
        if not isinstance(patches, dict):
            raise ValueError("patches must be a JSON object")
    except (json.JSONDecodeError, ValueError) as e:
        err(f"Invalid patches: {e}"); return
    strip_raw = ask("Comma-separated claims to remove (optional)", "")
    strip = [x.strip() for x in strip_raw.split(",") if x.strip()] if strip_raw else []
    force_hs = (ch == "3")
    try:
        forged = forge_from_token(
            tok, secret, patches,
            alg="HS256" if force_hs else None,
            strip_claims=strip,
        )
    except ValueError as e:
        err(str(e)); return
    ok("Forged token (lab):")
    print(f"  {color(forged, C.GREEN)}")
    # quick self-check
    if verify_hmac(decode_jwt(forged), secret) is True:
        ok("Self-verify: HMAC signature OK with provided secret.")
    offer_clipboard(forged)
    offer_save(forged + "\n", f"ojwtx-forged-{datetime.now():%Y%m%d-%H%M%S}.jwt")

def module_jwks() -> None:
    print_header("JWKS Viewer — URL or file")
    src = ask("JWKS URL or local file path")
    if not src:
        err("No source."); return
    info("Loading…")
    jwks = load_jwks(src)
    render_jwks(jwks)
    if jwks.get("keys"):
        offer_save(json.dumps({"keys": jwks["keys"]}, indent=2),
                   f"ojwtx-jwks-{datetime.now():%Y%m%d-%H%M%S}.json")

def module_batch() -> None:
    print_header("Batch Audit — tokens file / HTTP logs")
    path = ask("Path to token list or log/HAR-like text file")
    if not path:
        err("No file."); return
    try:
        tokens = read_token_list(path)
    except (OSError, FileNotFoundError) as e:
        err(str(e)); return
    if not tokens:
        warn("No tokens found in file."); return
    ok(f"Found {len(tokens)} token(s)")
    wl = ask("Optional extra wordlist path", "")
    skip = not confirm("Run weak-secret dictionary per token?", default=False)
    reps = run_batch_audit(tokens, wordlist_path=wl or None, skip_crack=skip, live=True)
    render_batch_summary(reps)
    offer_export(reps, label="batch")

def module_verify() -> None:
    print_header("HMAC Verify — user-supplied secret")
    tok = _ask_token()
    if not tok:
        err("No token."); return
    decoded = decode_jwt(tok)
    if decoded.get("error"):
        err(decoded["error"]); return
    alg = (decoded.get("alg") or "").upper()
    if alg not in _HMAC_ALGS:
        warn(f"alg={alg or '—'} is not HS* — stdlib verify unsupported for asymmetric algs.")
        hint("Decode + audit still work. Use a crypto library for RS*/ES* verify.")
        return
    secret_raw = ask("HMAC secret (text or @file)")
    try:
        secret = load_secret_input(secret_raw)
    except OSError as e:
        err(f"Cannot load secret: {e}"); return
    ok_v = verify_hmac(decoded, secret)
    if ok_v is True:
        ok("Signature VALID for the provided secret.")
    elif ok_v is False:
        err("Signature INVALID for the provided secret.")
    else:
        warn("Verification not applicable.")

def module_extract() -> None:
    print_header("Extract Bearer / JWT from pasted text")
    hint("Paste HTTP logs or HAR-like text. End with an empty line.")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if not ln.strip():
            break
        lines.append(ln)
    text = "\n".join(lines)
    toks = extract_tokens_from_text(text)
    if not toks:
        warn("No tokens found.")
        return
    ok(f"{len(toks)} token(s) extracted")
    for i, t in enumerate(toks, 1):
        print(f"  {color(f'[{i}]', C.GREEN)} {t[:70]}{'…' if len(t)>70 else ''}")
    if confirm("Audit all extracted tokens?", default=True):
        reps = run_batch_audit(toks, skip_crack=not confirm("Weak-secret test?", default=False))
        render_batch_summary(reps)
        offer_export(reps, label="extract")
    else:
        offer_save("\n".join(toks) + "\n", f"ojwtx-extracted-{datetime.now():%Y%m%d-%H%M%S}.txt")

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            val = CONFIG[k]
            shown = json.dumps(val) if isinstance(val, list) else str(val)
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(shown[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear()
            CONFIG.update({
                k: (list(v) if isinstance(v, list) else v)
                for k, v in _DEFAULT_CONFIG.items()
            })
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif isinstance(cur, list):
            raw = ask(f"New comma-separated list for {k}", ",".join(str(x) for x in cur))
            CONFIG[k] = [x.strip() for x in raw.split(",") if x.strip()]
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if k == "timeout" and not 1 <= nv <= 120:
                        raise ValueError("timeout must be 1–120s")
                elif isinstance(cur, int):
                    nv = int(v)
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OJwtX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Save dir: {CONFIG.get('save_dir')}")
    print()
    section("Capabilities")
    hint("Decode compact JWT/JWS/JWE (JWE structure only)")
    hint("HMAC-SHA256/384/512 verify + lab forge (stdlib hashlib/hmac)")
    hint("RS*/ES*/PS*/EdDSA: decode + security flags only (no asym verify)")
    hint("Weak-secret offline dictionary (~200 built-in + custom wordlist)")
    hint("JWKS fetch with timeout; offline JWKS files")
    print()
    section("Ethical use")
    wrap_print(
        "Forge helpers and secret cracking are for authorized security testing "
        "and labs only. Audit only tokens and systems you own or have permission "
        "to assess. OJwtX never exfiltrates data over the network except optional "
        "JWKS URL fetches you initiate.",
        indent=4, clr=C.ORANGE,
    )
    print()
    section("Built-in weak secrets")
    info(f"{len(_BUILTIN_WEAK_SECRETS)} entries loaded")

def module_help() -> None:
    print_header("Help — OJwtX")
    help_text = f"""
OJwtX is a JWT / JWS / JWE security auditor for OWL OS.

Interactive menu
  [1] Decode     Parse header/payload/signature without verifying
  [2] Audit      Full security checks + optional weak-secret crack
  [3] Claims     Required-claim checklist + sensitive scan + timing
  [4] Compare    Diff two JWTs at header/claim level
  [5] Forge      LAB-ONLY rebuild/sign with your secret (HS*)
  [6] Verify     Check HS* signature against a supplied secret
  [7] JWKS       Fetch or open a JWKS and list keys
  [8] Batch      Audit many tokens from a file / HTTP log
  [9] Extract    Pull Bearer tokens from pasted logs
  [S] Settings   Persist options in ~/OJwtX/config.json
  [A] About      Version, ethics, crypto notes
  [H] Help       This screen
  [X] Exit

CLI examples
  OJwtX --decode TOKEN
  OJwtX --audit TOKEN
  OJwtX --audit TOKEN --secret wordlist.txt
  OJwtX --batch tokens.txt
  OJwtX --jwks https://example.com/.well-known/jwks.json
  OJwtX --jwks ./jwks.json
  OJwtX --version
  OJwtX --help

Security checks include
  • alg:none / missing signature
  • HS/RS confusion guidance
  • Weak HMAC dictionary offline test
  • exp / nbf / iat skew and missing exp
  • Oversized tokens
  • Sensitive claim names (password, ssn, …)
  • kid path traversal and jku/x5u hints
  • Unescaped HTML-special characters in claims
  • Required iss/aud/sub/exp (+ custom list)

Config file: {_CONFIG_FILE}
Default save directory: ~/OJwtX
"""
    print(help_text)
