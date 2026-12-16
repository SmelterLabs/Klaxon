"""Let renderer.py import on a machine without tkinter (CI, Linux).

renderer.py imports tkinter at module level. The tests never build a real
window (they use RendererApp.__new__ and mock the render methods), so a
minimal stand-in is enough. On the PC, where tkinter exists, this is a no-op.

Import this module before anything that imports renderer.renderer.
"""
from __future__ import annotations

import sys
import types
from unittest.mock import MagicMock

try:  # pragma: no cover - the real thing is available on the PC
    import tkinter  # noqa: F401
except ImportError:  # pragma: no cover - exercised on Linux CI boxes
    tk = types.ModuleType("tkinter")

    class TclError(Exception):
        pass

    tk.TclError = TclError
    for name in ("Tk", "Toplevel", "Frame", "Label", "Button", "Canvas", "Scrollbar"):
        setattr(tk, name, MagicMock(name=f"tkinter.{name}"))
    sys.modules["tkinter"] = tk
