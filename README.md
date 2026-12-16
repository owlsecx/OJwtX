<h1 align="center">🦉 OJwtX</h1>

<p align="center"><b>JWT / JWS Security Analyzer &amp; Audit Toolkit</b><br/>
decode · alg=none · weak-HMAC crack · confusion attacks · claims · JWKS · forge (lab) · batch</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OJwtX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse and forge tokens only in labs or against systems you are permitted to test. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · optional network only for JWKS fetch.

OJwtX decodes and audits JSON Web Tokens offline. It splits and decodes the
header / payload / signature, then runs a security audit engine: `alg=none`
acceptance, weak-HMAC secrets (cracked against a built-in ~200-secret wordlist),
RS→HS algorithm-confusion, missing or absent expiry and other claim problems,
`kid` injection and JWKS issues. It analyses claims, diffs two tokens, fetches
JWKS (network or offline file), extracts tokens from batches and `Authorization:
Bearer` headers, and includes lab-only forge helpers. Reports export to TXT /
JSON / CSV.

## 💭 Why I built this

JWT bugs are classic and still everywhere: a server that honours `alg=none`, an
HS256 token signed with `secret`, an RS256 verifier tricked into HMAC with the
public key. I wanted one terminal tool that takes a token and immediately tells
me what's wrong — including trying the obvious weak secrets — plus the claims, a
diff, and lab-only forging to prove the finding, all offline and scriptable.

## ✨ Features

- **Decode** — header / payload / signature, human-readable claims
- **Audit engine** — `alg=none`, weak HMAC (built-in wordlist crack),
  algorithm-confusion, missing/!expiry, `nbf`/`iat` sanity, `kid` injection
- **Claims analyzer** — issuer / audience / expiry with `--expect-iss` / `--expect-aud`
- **Compare** two tokens (field diff)
- **JWKS** — fetch over the network or from an offline file
- **Forge helpers** — lab-only (alg=none, blank-key, re-sign)
- **Batch** analysis and **Bearer** header extraction
- **Verify** a signature with a supplied `--secret` / `--key`
- **Exports** — TXT / JSON / CSV, `--export-wordlist`
- **Self-test** (`--selftest`)
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OJwtX.git
cd OJwtX
pip install .          # installs the `OJwtX` command
# or: python3 -m ojwtx
```

## 🚀 Usage

```bash
OJwtX                                        # interactive menu
OJwtX --decode <token>                       # decode header / payload
OJwtX --audit <token>                        # full security audit
OJwtX --audit <token> --json                 # machine-readable
OJwtX --verify <token> --secret 's3cr3t'     # verify an HS signature
OJwtX --claims <token> --expect-iss acme --expect-aud api
OJwtX --compare <tokenA> <tokenB>            # diff two tokens
OJwtX --jwks https://host/.well-known/jwks.json
OJwtX --batch tokens.txt | --selftest | --version
```

## 🗂️ Project layout

A Python package (`ojwtx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `jwt_core`,
`weak_secrets`, `audit_engine`, `claims_analyzer`, `compare`, `forge`, `jwks`,
`batch_bearer`, `exports`, `render`, `session_state`, `interactive_modules`,
`main_menu`, `extended_analyzers`, `cli_non_interactive_mode`, `selftest` and
`entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
