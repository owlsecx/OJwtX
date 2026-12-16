from __future__ import annotations

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color, terminal_width

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


def banner() -> None:
    w = terminal_width()
    art = r"""
  ██████╗      ██╗██╗    ██╗████████╗██╗  ██╗
 ██╔═══██╗     ██║██║    ██║╚══██╔══╝╚██╗██╔╝
 ██║   ██║     ██║██║ █╗ ██║   ██║    ╚███╔╝
 ██║   ██║██   ██║██║███╗██║   ██║    ██╔██╗
 ╚██████╔╝╚█████╔╝╚███╔███╔╝   ██║   ██╔╝ ██╗
  ╚═════╝  ╚════╝  ╚══╝╚══╝    ╚═╝   ╚═╝  ╚═╝"""
    print(color(art, C.CYAN))
    print(color(f"  JWT / JWS / JWE Security Auditor  v{__version__}", C.MAGENTA + C.BOLD))
    print(color("  Decode │ Audit │ Claims │ Compare │ Forge │ JWKS │ Batch", C.WHITE))
    print()
    print(
        color("  Author  : ", C.DIM) + color(__author__, C.CYAN) +
        color("   │   Website : ", C.DIM) + color(__website__, C.CYAN)
    )
    print(color("─" * min(w, 70), C.CYAN))
    print()
