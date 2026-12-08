"""Pick a local model the host can actually run.

Paratz never suggests a model larger than the machine can hold. The memory a
model needs is estimated from its 4-bit (Q4_K_M) download size — the default
quantization Ollama pulls — plus ~20% for the KV cache and runtime and a fixed
allowance for the context window. That matches the common planning rule of
about 0.6 GB per billion parameters at Q4.

The budget is:

- with an NVIDIA GPU: 90% of its VRAM (the model must fit fully on the GPU,
  otherwise it spills to system RAM and becomes slow);
- on Apple Silicon: the share of unified memory macOS lets the GPU use;
- CPU only: half the RAM (never more than 80% of what is free right now), and
  capped at the 7B tier, because bigger models run too slowly on a CPU to be
  useful for an agent that makes many calls;
- ``PARATZ_MODEL_BUDGET_GB`` can lower that budget (e.g. to keep memory free
  for other work); it can raise it only when the hardware could not be measured.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field

from ..hostinfo import HostProfile, OllamaStatus

OVERHEAD = 1.2  # KV cache + runtime, on top of the weights
CONTEXT_GB = 0.5  # context window allowance
GB_PER_B_PARAMS_Q4 = 0.62  # fallback when only the parameter count is known
CPU_MAX_PARAMS_B = 7.0


@dataclass(frozen=True)
class Tier:
    key: str
    model: str  # an Ollama tag
    params_b: float
    download_gb: float  # Q4_K_M size of the Ollama tag
    label: str

    @property
    def need_gb(self) -> float:
        return round(self.download_gb * OVERHEAD + CONTEXT_GB, 1)


# Smallest first. Qwen2.5-Coder: open weights, good at code and HTTP payloads,
# available at every size, all on Ollama.
TIERS: tuple[Tier, ...] = (
    Tier("xs", "ollama/qwen2.5-coder:1.5b", 1.5, 1.0, "Minimal"),
    Tier("s", "ollama/qwen2.5-coder:3b", 3.0, 1.9, "Light"),
    Tier("m", "ollama/qwen2.5-coder:7b", 7.0, 4.7, "Balanced"),
    Tier("l", "ollama/qwen2.5-coder:14b", 14.0, 9.0, "Strong"),
    Tier("xl", "ollama/qwen2.5-coder:32b", 32.0, 20.0, "Workstation"),
)


@dataclass
class Recommendation:
    model: str | None  # None: stay on the offline stub
    tier: str | None
    label: str
    need_gb: float | None
    budget_gb: float | None
    accelerator: str  # "nvidia" | "apple" | "cpu" | "unknown"
    reason: str
    installed: bool = False
    pull_command: str | None = None
    installed_alternatives: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _env_budget(env: dict[str, str]) -> float | None:
    raw = env.get("PARATZ_MODEL_BUDGET_GB")
    try:
        value = float(raw) if raw else None
    except ValueError:
        return None
    return value if value and value > 0 else None


def memory_budget(host: HostProfile, env: dict[str, str] | None = None) -> tuple[float | None, str]:
    """The memory (GB) a local model may use on this host, and where it lives."""
    env = os.environ if env is None else env
    detected: float | None
    gpu = host.best_gpu
    if gpu is not None:
        detected = gpu.vram_gb * (0.9 if gpu.kind == "nvidia" else 1.0)
        accel = gpu.kind
    elif host.ram_gb:
        detected = host.ram_gb * 0.5
        if host.ram_available_gb:
            detected = min(detected, host.ram_available_gb * 0.8)
        accel = "cpu"
    else:
        detected, accel = None, "unknown"

    override = _env_budget(env)
    if override is not None:
        # The override may lower the budget; it can only raise it when nothing
        # was detected (so a typo cannot make Paratz suggest an oversized model).
        detected = override if detected is None else min(override, detected)
    return (round(detected, 1) if detected is not None else None), accel


def _ollama_name(model: str) -> str:
    return model.split("/", 1)[1] if "/" in model else model


def estimate_need_gb(model: str, installed: dict[str, float] | None = None) -> float | None:
    """Memory a local model needs, from its installed size or its name ("7b")."""
    name = _ollama_name(model)
    for tier in TIERS:
        if _ollama_name(tier.model) == name:
            return tier.need_gb
    size = (installed or {}).get(name) or (installed or {}).get(f"{name}:latest")
    if size:
        return round(size * OVERHEAD + CONTEXT_GB, 1)
    match = re.search(r"(?<![\d.])(\d+(?:\.\d+)?)b\b", name.lower())
    if match:
        return round(float(match.group(1)) * GB_PER_B_PARAMS_Q4 * OVERHEAD + CONTEXT_GB, 1)
    return None


def is_local_model(model: str) -> bool:
    return model.startswith(("ollama/", "ollama_chat/"))


def fit_warning(
    model: str,
    host: HostProfile,
    installed: dict[str, float] | None = None,
    env: dict[str, str] | None = None,
) -> str | None:
    """A warning if a local model is too big for this host, else None."""
    if not is_local_model(model):
        return None
    need = estimate_need_gb(model, installed)
    budget, accel = memory_budget(host, env)
    if need is None or budget is None:
        return None
    if need > budget:
        where = "GPU memory" if accel in ("nvidia", "apple") else "RAM"
        return (
            f"{model} needs about {need:.1f} GB but this machine can give a model "
            f"about {budget:.1f} GB of {where}; it will be very slow or fail to load. "
            "Run 'paratz doctor' for a model that fits."
        )
    return None


def recommend(
    host: HostProfile,
    ollama: OllamaStatus | None = None,
    env: dict[str, str] | None = None,
) -> Recommendation:
    """The largest model tier that comfortably fits this host — never bigger."""
    budget, accel = memory_budget(host, env)
    installed = ollama.models if ollama and ollama.reachable else {}

    if budget is None:
        # Unknown hardware: be conservative rather than optimistic.
        tier = TIERS[1]
        reason = "Could not measure this machine's memory, so Paratz suggests a light model."
    else:
        candidates = [t for t in TIERS if t.need_gb <= budget]
        if accel == "cpu":
            candidates = [t for t in candidates if t.params_b <= CPU_MAX_PARAMS_B]
        if not candidates:
            return Recommendation(
                model=None,
                tier=None,
                label="Offline",
                need_gb=None,
                budget_gb=budget,
                accelerator=accel,
                reason=(
                    f"About {budget:.1f} GB is available for a model — not enough for "
                    "even the smallest one. Paratz keeps running on its offline engine; "
                    "the validators still prove every finding."
                ),
            )
        tier = candidates[-1]
        where = {
            "nvidia": "of GPU memory",
            "apple": "of unified memory usable by the GPU",
            "cpu": "of RAM (no supported GPU found, so it runs on the CPU)",
        }[accel]
        reason = f"About {budget:.1f} GB {where}; the {tier.params_b:g}B model needs ~{tier.need_gb:.1f} GB."
        if accel == "cpu" and any(
            t.need_gb <= budget for t in TIERS if t.params_b > CPU_MAX_PARAMS_B
        ):
            reason += " Larger models would fit in RAM but run too slowly on a CPU."

    name = _ollama_name(tier.model)
    is_installed = name in installed
    alternatives = sorted(
        n
        for n in installed
        if n != name
        and (need := estimate_need_gb(f"ollama/{n}", installed)) is not None
        and budget is not None
        and need <= budget
    )
    return Recommendation(
        model=tier.model,
        tier=tier.key,
        label=tier.label,
        need_gb=tier.need_gb,
        budget_gb=budget,
        accelerator=accel,
        reason=reason,
        installed=is_installed,
        pull_command=None if is_installed else f"ollama pull {name}",
        installed_alternatives=alternatives,
    )
