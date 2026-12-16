from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
import sys

from .config import CONFIG
from .jwt_core import _HS_ALGS, verify_hmac
from .ui_primitives import progress_bar, warn

# ═══════════════════════════════════════════════════════════════
# BUILT-IN WEAK HMAC SECRET WORDLIST (~200 common secrets)
# ═══════════════════════════════════════════════════════════════


_BUILTIN_WEAK_SECRETS: List[str] = [
    # empty / trivial
    "", " ", "secret", "Secret", "SECRET", "password", "Password", "PASSWORD",
    "pass", "passw0rd", "p@ssw0rd", "123456", "12345678", "123456789", "1234567890",
    "qwerty", "abc123", "letmein", "welcome", "admin", "Admin", "ADMIN",
    "root", "toor", "test", "Test", "TEST", "testing", "guest", "user",
    "default", "changeme", "changeit", "password1", "password123",
    # jwt-themed
    "jwt", "JWT", "jwtsecret", "jwt_secret", "jwt-secret", "jwtsecretkey",
    "jwt_secret_key", "jwttoken", "jwt-token", "your-256-bit-secret",
    "your-512-bit-secret", "your-secret-key", "supersecret", "super-secret",
    "mysecret", "my-secret", "my_secret", "mysecretkey", "secretkey",
    "secret_key", "secret-key", "hmacsecret", "hmac_secret", "signingkey",
    "signing_key", "signing-key", "token_secret", "token-secret",
    "access_secret", "refresh_secret", "auth_secret", "api_secret",
    # frameworks / tutorials
    "shhhhh", "shhh", "keyboard cat", "keyboardcat", "express", "express-session",
    "session", "sessionsecret", "cookie-secret", "cookiesecret",
    "django-insecure", "django.secret", "flask-secret", "dev-secret",
    "development", "production", "staging", "local", "localhost",
    "example", "sample", "demo", "dummy", "placeholder", "changethis",
    "replace_me", "TODO", "FIXME", "xxx", "xxxx", "xxxxx",
    # common short keys
    "key", "Key", "KEY", "private", "privatekey", "private_key",
    "aeskey", "aes_key", "master", "masterkey", "master_key",
    "app_secret", "appsecret", "appserver", "server_secret",
    "client_secret", "clientsecret", "oauth_secret", "oauth",
    # numbers / patterns
    "000000", "111111", "123123", "654321", "987654321", "1q2w3e4r",
    "1qaz2wsx", "qwertyuiop", "asdfghjkl", "zxcvbnm", "iloveyou",
    "monkey", "dragon", "baseball", "football", "mustang", "shadow",
    "sunshine", "princess", "trustno1", "whatever", "hello", "world",
    # uuid-like / hex-ish weak
    "00000000", "ffffffff", "deadbeef", "cafebabe", "0xdeadbeef",
    "a", "aa", "aaa", "aaaa", "b", "c", "x", "z", "1", "0", "42",
    "hunter2", "correcthorsebatterystaple", "swordfish", "opensesame",
    # auth / api themed
    "bearer", "Bearer", "Authorization", "auth", "Auth", "AUTH",
    "apikey", "api_key", "api-key", "x-api-key", "xsrf", "csrf",
    "nonce", "salt", "pepper", "iv", "hmac", "sha256", "md5",
    # owl / lab themed (harmless defaults people may leave)
    "owl", "owlsec", "owlos", "khaled", "OJwtX", "ojwtx",
    "lab", "labsecret", "pentest", "security", "hackthebox",
    "ctf", "flag", "s3cr3t", "s3cret", "Secr3t!", "P@ssw0rd!",
    "Welcome1", "Welcome123", "Admin123", "Root1234",
    # more common defaults
    "thisisasecret", "this_is_a_secret", "verysecret", "ultrasecret",
    "topsecret", "classified", "confidential", "internal",
    "company", "corp", "enterprise", "microservice", "node",
    "spring", "springboot", "rails", "laravel", "symfony",
    "nestjs", "fastapi", "django", "flask", "gin", "echo",
    "go-secret", "python-secret", "java-secret", "dotnet-secret",
    "HS256", "HS384", "HS512", "RS256", "none", "null", "undefined",
    "true", "false", "yes", "no", "on", "off",
]

def load_wordlist(path: Optional[str] = None) -> List[bytes]:
    """Load secrets as bytes; starts with built-in, optionally merges a file."""
    seen = set()
    out: List[bytes] = []
    for s in _BUILTIN_WEAK_SECRETS:
        b = s.encode("utf-8")
        if b not in seen:
            seen.add(b)
            out.append(b)
    if path:
        p = Path(str(path).strip().strip("'\"")).expanduser()
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    ln = ln.rstrip("\n\r")
                    if not ln or ln.lstrip().startswith("#"):
                        continue
                    b = ln.encode("utf-8")
                    if b not in seen:
                        seen.add(b)
                        out.append(b)
        except OSError as e:
            warn(f"Could not read wordlist {p}: {e}")
    limit = int(CONFIG.get("weak_secret_limit", 500) or 500)
    return out[: max(1, limit)]

def crack_hs_secret(decoded: Dict[str, Any], secrets: Sequence[bytes],
                    progress: bool = False) -> Optional[bytes]:
    """Offline HMAC dictionary test. Returns matching secret bytes or None."""
    alg = (decoded.get("alg") or "").upper()
    if alg not in _HS_ALGS:
        return None
    total = len(secrets)
    for i, sec in enumerate(secrets, 1):
        if progress and i % 25 == 0:
            sys.stdout.write("\r" + progress_bar(i, total, label=f"secrets {i}/{total}"))
            sys.stdout.flush()
        if verify_hmac(decoded, sec) is True:
            if progress:
                print()
            return sec
    if progress and total:
        print()
    return None
