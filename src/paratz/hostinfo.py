"""What the machine Paratz runs on can handle.

Used by onboarding (``paratz doctor``, ``paratz setup``, the web UI) to suggest
a local model that actually fits, instead of a model the host cannot run.

Standard library only, and best effort: every probe has a short timeout and any
failure simply means "unknown" — detection never breaks a command. Nothing here
leaves the machine: the only network call is to a local Ollama server.

Overrides (environment):

- ``PARATZ_MODEL_BUDGET_GB``  cap the memory a suggested model may use
- ``OLLAMA_HOST``             where Ollama listens (default 127.0.0.1:11434)
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

GIB = 1024**3
_PROBE_TIMEOUT = 3.0


@dataclass
class GpuInfo:
    name: str
    vram_gb: float
    kind: str  # "nvidia" | "apple" (unified memory)


@dataclass
class HostProfile:
    os: str
    arch: str
    cpu_count: int
    ram_gb: float | None
    ram_available_gb: float | None
    gpus: list[GpuInfo] = field(default_factory=list)

    @property
    def best_gpu(self) -> GpuInfo | None:
        return max(self.gpus, key=lambda g: g.vram_gb, default=None)

    def to_dict(self) -> dict:
        data = asdict(self)
        gpu = self.best_gpu
        data["accelerator"] = gpu.kind if gpu else "cpu"
        return data


# ---- memory ---------------------------------------------------------------
def _ram_windows() -> tuple[float | None, float | None]:
    class MemoryStatusEx(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = MemoryStatusEx()
    status.dwLength = ctypes.sizeof(MemoryStatusEx)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
        return None, None
    return status.ullTotalPhys / GIB, status.ullAvailPhys / GIB


def _ram_linux() -> tuple[float | None, float | None]:
    values: dict[str, float] = {}
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            values[key] = int(parts[0]) * 1024 / GIB
    return values.get("MemTotal"), values.get("MemAvailable")


def _ram_macos() -> tuple[float | None, float | None]:
    out = _run(["sysctl", "-n", "hw.memsize"])
    total = int(out) / GIB if out and out.strip().isdigit() else None
    return total, None


def _memory() -> tuple[float | None, float | None]:
    try:
        system = platform.system()
        if system == "Windows":
            return _ram_windows()
        if system == "Linux":
            return _ram_linux()
        if system == "Darwin":
            return _ram_macos()
    except Exception:  # noqa: BLE001, S110 (detection is best effort)
        pass
    return None, None


# ---- GPU ------------------------------------------------------------------
def _run(cmd: list[str]) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        done = subprocess.run(
            cmd, capture_output=True, text=True, timeout=_PROBE_TIMEOUT, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _nvidia_gpus() -> list[GpuInfo]:
    out = _run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"])
    gpus = []
    for line in (out or "").splitlines():
        name, _, mib = line.rpartition(",")
        try:
            gpus.append(GpuInfo(name=name.strip(), vram_gb=float(mib) / 1024, kind="nvidia"))
        except ValueError:
            continue
    return gpus


def _apple_gpu(ram_gb: float | None) -> list[GpuInfo]:
    if platform.system() != "Darwin" or platform.machine() != "arm64" or not ram_gb:
        return []
    # Apple Silicon shares memory between CPU and GPU. macOS lets the GPU wire
    # roughly 2/3 of RAM on small machines and 3/4 on larger ones.
    share = 0.75 if ram_gb > 36 else 0.66
    return [GpuInfo(name="Apple Silicon (unified memory)", vram_gb=ram_gb * share, kind="apple")]


def detect_host() -> HostProfile:
    total, available = _memory()
    gpus = _nvidia_gpus() or _apple_gpu(total)
    return HostProfile(
        os=platform.system() or "unknown",
        arch=platform.machine() or "unknown",
        cpu_count=os.cpu_count() or 1,
        ram_gb=round(total, 1) if total else None,
        ram_available_gb=round(available, 1) if available else None,
        gpus=gpus,
    )


# ---- Ollama -----------------------------------------------------------------
@dataclass
class OllamaStatus:
    reachable: bool
    base_url: str
    version: str | None = None
    models: dict[str, float] = field(default_factory=dict)  # name -> size in GB

    def to_dict(self) -> dict:
        return asdict(self)


def ollama_base_url(env: dict[str, str] | None = None) -> str:
    env = os.environ if env is None else env
    host = (env.get("OLLAMA_HOST") or "127.0.0.1:11434").strip().rstrip("/")
    if not host.startswith(("http://", "https://")):
        host = "http://" + host
    # OLLAMA_HOST=0.0.0.0 means "listen everywhere"; connect to loopback.
    return host.replace("://0.0.0.0", "://127.0.0.1")


def _get_json(url: str) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=_PROBE_TIMEOUT) as resp:
            data = json.loads(resp.read(2_000_000).decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def probe_ollama(base_url: str | None = None) -> OllamaStatus:
    base = base_url or ollama_base_url()
    version = _get_json(f"{base}/api/version")
    if version is None:
        return OllamaStatus(reachable=False, base_url=base)
    tags = _get_json(f"{base}/api/tags") or {}
    models: dict[str, float] = {}
    for item in tags.get("models", []) if isinstance(tags.get("models"), list) else []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            size = item.get("size")
            models[item["name"]] = round(size / GIB, 1) if isinstance(size, int) else 0.0
    return OllamaStatus(
        reachable=True, base_url=base, version=str(version.get("version") or ""), models=models
    )
