from __future__ import annotations

import os
import sys
import traceback

from .cli_non_interactive_mode import cli_main
from .colour_design_system import C, color
from .main_menu import main_menu
from .selftest import _selftest

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        try:
            sys.exit(_selftest())
        except AssertionError as e:
            print(f"[FAIL] {e}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"[FAIL] {e}", file=sys.stderr)
            traceback.print_exc()
            sys.exit(1)
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except Exception as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            if os.environ.get("OJWTX_DEBUG"):
                traceback.print_exc()
            sys.exit(1)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
