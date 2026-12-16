from __future__ import annotations

from .audit_engine import _now_ts, run_audit
from .batch_bearer import extract_tokens_from_text
from .compare import diff_jwts
from .forge import forge_blank
from .jwt_core import b64url_encode, decode_jwt, verify_hmac
from .weak_secrets import crack_hs_secret, load_wordlist

# ═══════════════════════════════════════════════════════════════
# SELF-TEST (optional, --selftest)
# ═══════════════════════════════════════════════════════════════


def _selftest() -> int:
    """Internal sanity checks — create HS256 token, audit, crack."""
    print("[*] OJwtX self-test")
    secret = b"ojwtx-lab-secret-do-not-use-in-prod"
    now = _now_ts()
    tok = forge_blank(secret, {
        "sub": "selftest",
        "iss": "owlsec.org",
        "aud": "ojwtx",
        "iat": now,
        "exp": now + 3600,
        "role": "tester",
    }, alg="HS256")
    print(f"[*] token={tok[:60]}…")
    dec = decode_jwt(tok)
    assert not dec.get("error"), dec.get("error")
    assert dec.get("alg") == "HS256"
    assert verify_hmac(dec, secret) is True
    assert verify_hmac(dec, b"wrong") is False
    # crack with wordlist that includes our secret
    wl = load_wordlist()
    wl.insert(0, secret)
    matched = crack_hs_secret(dec, wl)
    assert matched == secret, "crack failed"
    # expired token
    expired = forge_blank(secret, {"sub": "x", "exp": now - 10000, "iat": now - 20000}, alg="HS256")
    rep = run_audit(expired, skip_crack=True)
    titles = [f["title"] for f in rep["findings"]]
    assert any("expired" in t.lower() for t in titles), titles
    # alg none
    none_tok = b64url_encode(b'{"alg":"none","typ":"JWT"}') + "." + \
               b64url_encode(b'{"sub":"x"}') + "."
    rep2 = run_audit(none_tok, skip_crack=True)
    assert any(f["check"] == "alg_none" for f in rep2["findings"])
    # compare
    tok2 = forge_blank(secret, {"sub": "selftest", "role": "admin", "iss": "owlsec.org",
                                 "aud": "ojwtx", "iat": now, "exp": now + 3600}, alg="HS256")
    d = diff_jwts(tok, tok2)
    assert d["payload_changes"], d
    # extract
    log = f"Authorization: Bearer {tok}\nGET / HTTP/1.1\n"
    found = extract_tokens_from_text(log)
    assert tok in found
    print("[+] all self-tests passed")
    return 0
