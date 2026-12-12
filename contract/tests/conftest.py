"""
Black-Box HTTP Contract Test Harness (contract/tests/conftest.py)
-----------------------------------------------------------------
Drives the Auth N&Z HTTP contract & Phase 4 interop suite against:
1. A running server specified via `AUTHNZ_BASE_URL` (e.g. `http://127.0.0.1:8099`), OR
2. An auto-spawned local Rust `authnz serve --memory-store` binary on an ephemeral port!
"""

import os
import pathlib
import socket
import subprocess
import tempfile
import time
import urllib.request

import pytest
import pytest_asyncio
from httpx import AsyncClient

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
EXTERNAL_BASE_URL = os.getenv("AUTHNZ_BASE_URL", "").strip().rstrip("/")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_authnz_binary() -> pathlib.Path:
    exe_name = "authnz.exe" if os.name == "nt" else "authnz"
    for profile in ("debug", "release"):
        candidate = REPO_ROOT / "target" / profile / exe_name
        if candidate.exists():
            return candidate
    raise RuntimeError(
        f"Rust `authnz` binary not found in target/{{debug,release}}/{exe_name}. "
        "Run `cargo build --bin authnz` or set AUTHNZ_BASE_URL."
    )


@pytest.fixture(scope="session")
def live_base_url() -> str:
    if EXTERNAL_BASE_URL:
        yield EXTERNAL_BASE_URL
        return

    binary = _find_authnz_binary()
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    outbox_fd, outbox_path = tempfile.mkstemp(prefix="authnz_test_outbox_", suffix=".jsonl")
    os.close(outbox_fd)
    os.environ["AUTHNZ_TEST_OUTBOX_FILE"] = outbox_path
    env = os.environ.copy()
    env.update(
        {
            "ENVIRONMENT": "testing",
            "REQUIRE_REDIS": "false",
            "WEBAUTHN_RP_ID": "localhost",
            "FRONTEND_URL": "http://localhost:3000",
            "AUTHNZ_ISSUER_URL": base_url,
            "JWT_USE_ED25519": "true",
            "ARGON2_MEMORY_COST_KIB": "4096",
            "ARGON2_TIME_COST": "1",
            "ARGON2_PARALLELISM": "1",
            "AUTHNZ_TEST_OUTBOX_FILE": outbox_path,
        }
    )

    proc = subprocess.Popen(
        [str(binary), "serve", "--host", "127.0.0.1", "--port", str(port), "--memory-store"],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{base_url}/health", timeout=1.0) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.15)
        if not ready:
            raise RuntimeError(f"Rust authnz server failed to start on {base_url}")
        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            os.remove(outbox_path)
        except OSError:
            pass


@pytest_asyncio.fixture
async def contract_client(live_base_url: str) -> AsyncClient:
    """HTTP client for stateless & interop contract tests against live Rust server."""
    async with AsyncClient(base_url=live_base_url, timeout=15.0) as client:
        yield client


@pytest_asyncio.fixture
async def db_contract_client(live_base_url: str) -> AsyncClient:
    """HTTP client for full stateful E2E IAM contract flow against live Rust server."""
    async with AsyncClient(base_url=live_base_url, timeout=15.0) as client:
        yield client
