"""Operational control of the gateway from the dashboard (health, local/Docker restart)."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import httpx

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})


def project_root() -> Path:
    return _PROJECT_ROOT


def is_local_gateway_url(gateway_url: str) -> bool:
    host = (urlparse(gateway_url).hostname or "").lower()
    return host in _LOCAL_HOSTS


def gateway_port(gateway_url: str, default: int = 8000) -> int:
    parsed = urlparse(gateway_url)
    if parsed.port:
        return parsed.port
    return default


def fetch_gateway_health(
    gateway_url: str, *, timeout: float = 5.0
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"{gateway_url.rstrip('/')}/health")
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}: {resp.text[:200]}"
        try:
            body = resp.json()
        except ValueError:
            body = {"status": "ok", "raw": resp.text[:200]}
        return body, None
    except httpx.RequestError as exc:
        return None, str(exc)


def _pids_on_port(port: int) -> list[int]:
    try:
        proc = subprocess.run(
            ["lsof", "-ti", f"tcp:{port}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    pids: list[int] = []
    for line in proc.stdout.strip().splitlines():
        try:
            pids.append(int(line.strip()))
        except ValueError:
            continue
    return pids


def _docker_gateway_running(root: Path) -> bool:
    try:
        proc = subprocess.run(
            ["docker", "compose", "ps", "--status", "running", "--services"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    return any(s.strip() == "gateway" for s in proc.stdout.splitlines())


def _restart_docker_gateway(root: Path) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["docker", "compose", "restart", "gateway"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except FileNotFoundError:
        return False, "Docker is not installed or not on the PATH."
    except subprocess.TimeoutExpired:
        return False, "Timeout restarting the gateway container."
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:400]
        return False, err or f"docker compose restart failed (exit {proc.returncode})"
    return True, "Gateway container restarted with docker compose."


def _stop_local_gateway(port: int) -> None:
    for pid in _pids_on_port(port):
        try:
            os.kill(pid, 15)
        except OSError:
            continue
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _pids_on_port(port):
            return
        time.sleep(0.2)
    for pid in _pids_on_port(port):
        try:
            os.kill(pid, 9)
        except OSError:
            continue


def _start_local_gateway(root: Path, *, port: int) -> Tuple[bool, str]:
    venv_python = root / ".venv" / "bin" / "python"
    if not venv_python.is_file():
        return False, f"`{venv_python}` not found. Use `./start.sh --local`."

    try:
        from dotenv import load_dotenv

        load_dotenv(root / ".env", override=False)
    except ImportError:
        pass

    env = os.environ.copy()
    env["PYTHONPATH"] = str(root)
    log_path = root / "data" / "gateway.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with log_path.open("a", encoding="utf-8") as log_file:
            subprocess.Popen(
                [
                    str(venv_python),
                    "-m",
                    "uvicorn",
                    "app.main:app",
                    "--host",
                    "0.0.0.0",
                    "--port",
                    str(port),
                ],
                cwd=str(root),
                env=env,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
    except OSError as exc:
        return False, f"Could not start uvicorn: {exc}"
    return True, f"Local gateway started (logs in `{log_path}`)."


def wait_for_gateway(gateway_url: str, *, timeout_s: float = 30.0) -> Tuple[bool, Optional[str]]:
    deadline = time.monotonic() + timeout_s
    last_err: Optional[str] = None
    while time.monotonic() < deadline:
        _body, err = fetch_gateway_health(gateway_url, timeout=2.0)
        if err is None:
            return True, None
        last_err = err
        time.sleep(0.5)
    return False, last_err or "Timeout waiting for /health"


def restart_gateway(gateway_url: str, *, root: Optional[Path] = None) -> Tuple[bool, str]:
    """
    Restart the gateway on localhost.

    - Docker Compose: ``docker compose restart gateway``
    - Local: stops the process on the port and launches uvicorn again
    """
    base = gateway_url.rstrip("/")
    if not is_local_gateway_url(base):
        return False, "Only a gateway on localhost / 127.0.0.1 can be restarted."

    root = root or project_root()
    port = gateway_port(base)

    if _docker_gateway_running(root):
        ok, msg = _restart_docker_gateway(root)
        if not ok:
            return False, msg
        ready, err = wait_for_gateway(base)
        if not ready:
            return False, f"{msg} but /health did not respond: {err}"
        return True, msg

    _stop_local_gateway(port)
    time.sleep(0.5)
    ok, msg = _start_local_gateway(root, port=port)
    if not ok:
        return False, msg
    ready, err = wait_for_gateway(base)
    if not ready:
        return False, f"{msg} but /health did not respond: {err}"
    return True, msg
