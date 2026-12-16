from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
import csv
import io
import json
import re
import subprocess
import sys

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .jwt_core import _pretty
from .ui_primitives import err, info, ok, stamp, warn

# ═══════════════════════════════════════════════════════════════
# EXPORT — TXT / JSON / CSV
# ═══════════════════════════════════════════════════════════════


def findings_to_txt(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    buf.write(f"OJwtX Report — v{__version__}\n")
    buf.write(f"Generated: {stamp()} (local) / {stamp(utc=True)} UTC\n")
    buf.write(f"Author: {__author__}  Website: {__website__}\n")
    buf.write("=" * 70 + "\n\n")
    for i, r in enumerate(reports, 1):
        buf.write(f"── Token #{i}  grade={r.get('grade')} score={r.get('score')} ──\n")
        buf.write(f"Preview: {r.get('token_preview')}\n")
        dec = r.get("decoded") or {}
        buf.write(f"alg={dec.get('alg')} kid={dec.get('kid')} typ={dec.get('typ')} "
                  f"size={dec.get('size')}\n")
        if dec.get("error"):
            buf.write(f"ERROR: {dec['error']}\n")
        buf.write("Header:\n" + _pretty(dec.get("header") or {}) + "\n")
        buf.write("Payload:\n" + _pretty(dec.get("payload") or {}) + "\n")
        buf.write("Findings:\n")
        for f in r.get("findings") or []:
            buf.write(f"  [{f['severity'].upper()}] {f['title']}\n")
            if f.get("detail"):
                buf.write(f"    detail: {f['detail']}\n")
            if f.get("fix"):
                buf.write(f"    fix: {f['fix']}\n")
            if f.get("evidence"):
                buf.write(f"    evidence: {f['evidence']}\n")
        buf.write("\n")
    return buf.getvalue()

def findings_to_json(reports: List[Dict[str, Any]]) -> str:
    clean = []
    for r in reports:
        clean.append({
            "token_preview": r.get("token_preview"),
            "grade": r.get("grade"),
            "score": r.get("score"),
            "counts": r.get("counts"),
            "audited_at": r.get("audited_at"),
            "header": (r.get("decoded") or {}).get("header"),
            "payload": (r.get("decoded") or {}).get("payload"),
            "alg": (r.get("decoded") or {}).get("alg"),
            "kid": (r.get("decoded") or {}).get("kid"),
            "error": (r.get("decoded") or {}).get("error"),
            "findings": r.get("findings"),
        })
    return json.dumps({"tool": "OJwtX", "version": __version__, "reports": clean},
                      indent=2, ensure_ascii=False, default=str)

def findings_to_csv(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["token_index", "preview", "grade", "score", "alg", "severity",
                "category", "check", "title", "detail", "fix", "evidence"])
    for i, r in enumerate(reports, 1):
        alg = (r.get("decoded") or {}).get("alg", "")
        prev = r.get("token_preview", "")
        for f in r.get("findings") or []:
            w.writerow([
                i, prev, r.get("grade"), r.get("score"), alg,
                f.get("severity"), f.get("category"), f.get("check"),
                f.get("title"), f.get("detail"), f.get("fix"), f.get("evidence"),
            ])
    return buf.getvalue()

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", (s or "token")[:40]) or "token"

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        try:
            save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        except EOFError:
            return
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    try:
        loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    except EOFError:
        loc_ch = "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        try:
            custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        except EOFError:
            custom = ""
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    try:
        fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    except EOFError:
        fname_r = ""
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        try:
            ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        except EOFError:
            ow = "n"
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not reports:
        return
    print()
    try:
        ans = input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower()
    except EOFError:
        return
    if ans != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  CSV")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    try:
        fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    except EOFError:
        fmt = "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"ojwtx-{label or 'report'}-{ts}"
    if fmt == "2":
        data, ext = findings_to_csv(reports), ".csv"
    elif fmt == "3":
        data, ext = findings_to_json(reports), ".json"
    else:
        data, ext = findings_to_txt(reports), ".txt"
    offer_save(data, base + ext, ask_first=False)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    try:
        cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    except EOFError:
        return
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
