"""
Native Rust PyO3 Core Loader (auth_nz/_bridge.py)
-------------------------------------------------
Loads the compiled Rust extension (`auth_nz._core`) from either an installed
wheel or the local package directory. Returns `None` if unavailable.

Security note:
  Because `_load_rust_core()` searches the `auth_nz` package directory for
  `_core*.{so,pyd}` binaries next to this module, ensure the installed Python
  `site-packages/auth_nz` directory is NOT writable by untrusted local users
  (standard root/read-only deployment permissions, e.g. `0755`/`0644`).
"""

from __future__ import annotations

from importlib.machinery import EXTENSION_SUFFIXES, ExtensionFileLoader
import importlib.util
import logging
from pathlib import Path
import sys
from typing import Any, Optional

logger = logging.getLogger("auth_nz._bridge")


def _load_rust_core() -> Optional[Any]:
    existing = sys.modules.get("auth_nz._core")
    if existing is not None:
        return existing

    pkg_dir = Path(__file__).resolve().parent
    for suffix in EXTENSION_SUFFIXES:
        for candidate in pkg_dir.glob(f"_core*{suffix}"):
            try:
                loader = ExtensionFileLoader("_core", str(candidate))
                spec = importlib.util.spec_from_loader("_core", loader)
                if spec is not None:
                    mod = importlib.util.module_from_spec(spec)
                    loader.exec_module(mod)
                    sys.modules["auth_nz._core"] = mod
                    return mod
            except Exception as exc:
                logger.warning("Failed to load native Rust extension %s: %s", candidate, exc)

    try:
        import auth_nz._core as mod  # type: ignore

        return mod
    except ImportError:
        return None


rust_core: Optional[Any] = _load_rust_core()
RUST_CORE_AVAILABLE: bool = rust_core is not None
