from __future__ import annotations

import os
import sys
import time
import traceback

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_audit, module_batch, module_claims, module_compare, module_decode, module_extract, module_forge, module_help, module_jwks, module_settings, module_verify
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Decode",          "parse header / payload / signature"),
    ("2",  C.GREEN,   "Security Audit",  "alg, timing, secrets, kid, claims"),
    ("3",  C.CYAN,    "Claims Analyzer", "required checklist + sensitive scan"),
    ("4",  C.CYAN,    "Compare",         "diff two JWTs claim-by-claim"),
    ("5",  C.MAGENTA, "Forge (Lab)",     "rebuild HS* token — authorized only"),
    ("6",  C.MAGENTA, "HMAC Verify",     "check signature with your secret"),
    ("7",  C.BLUE,    "JWKS Viewer",     "fetch URL or open local JWKS file"),
    ("8",  C.BLUE,    "Batch Audit",     "scan a file of tokens / HTTP logs"),
    ("9",  C.BLUE,    "Extract Bearer",  "pull JWTs from pasted log text"),
    ("S",  C.YELLOW,  "Settings",        "timeout, skew, required claims …"),
    ("A",  C.YELLOW,  "About",           "version, ethics, crypto notes"),
    ("H",  C.YELLOW,  "Help",            "modules & CLI reference"),
    ("X",  C.RED,     "Exit",            ""),
]

_DISPATCH = {
    "1": module_decode,
    "2": module_audit,
    "3": module_claims,
    "4": module_compare,
    "5": module_forge,
    "6": module_verify,
    "7": module_jwks,
    "8": module_batch,
    "9": module_extract,
    "S": module_settings,
    "A": module_about,
    "H": module_help,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:  # noqa: BLE001 — never crash the menu
                err(f"Module error: {e}")
                if os.environ.get("OJWTX_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
