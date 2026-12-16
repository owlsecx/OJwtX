# OJwtX — JWT / JWS Security Analyzer & Audit Toolkit
# Decodes and audits JSON Web Tokens offline: base64url + JWT core
# (header / payload / signature), a security audit engine (alg=none,
# weak HMAC with a built-in ~200-secret wordlist, confusion attacks,
# missing/!expiry claims, kid injection, JWKS issues), a claims
# analyzer, two-token diff, lab-only forge helpers, JWKS fetch
# (network or offline file), batch and Bearer-header extraction, and
# TXT / JSON / CSV reports. Standard library only (optional network
# for JWKS fetch).

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
