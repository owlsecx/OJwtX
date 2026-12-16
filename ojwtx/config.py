from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import json

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_APP_DIR     = Path.home() / "OJwtX"
_CONFIG_FILE = _APP_DIR / "config.json"
_WORDLIST_DIR = _APP_DIR / "wordlists"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "timeout":          8.0,
    "clock_skew_secs":  60,
    "max_token_bytes":  8192,
    "require_iss":      True,
    "require_aud":      True,
    "require_sub":      True,
    "require_exp":      True,
    "custom_required":  [],
    "sensitive_claims": [
        "password", "passwd", "secret", "ssn", "credit_card", "creditcard",
        "card_number", "cvv", "pin", "private_key", "api_key", "apikey",
        "access_token", "refresh_token", "session", "otp",
    ],
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
    "warn_alg_none":    True,
    "warn_hs_rs":       True,
    "weak_secret_limit": 500,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    cfg["sensitive_claims"] = list(_DEFAULT_CONFIG["sensitive_claims"])
    cfg["custom_required"] = list(_DEFAULT_CONFIG["custom_required"])
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k not in cfg:
                        continue
                    if isinstance(cfg[k], list) and isinstance(v, list):
                        cfg[k] = [str(x) for x in v]
                    elif isinstance(cfg[k], bool) and isinstance(v, bool):
                        cfg[k] = v
                    elif isinstance(cfg[k], float) and isinstance(v, (int, float)):
                        cfg[k] = float(v)
                    elif isinstance(cfg[k], int) and isinstance(v, int):
                        cfg[k] = v
                    elif isinstance(cfg[k], str) and isinstance(v, str):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
