from __future__ import annotations

from typing import Any, Dict, Optional

# ═══════════════════════════════════════════════════════════════
# SESSION STATE
# ═══════════════════════════════════════════════════════════════
# Last analysed JWT / report, reassigned at runtime — other modules
# access these qualified (session_state._LAST_REPORT, ...) to see the
# live value.

_LAST_REPORT: Optional[Dict[str, Any]] = None
_LAST_TOKEN: str = ""
