"""LLM provider abstraction.

Paratz is model-agnostic: tasks are routed to whatever model is configured, via
a thin interface. The core ships a deterministic offline ``StubProvider`` so the
tool runs with no API key, in tests and in CI. Real work goes through a
LiteLLM-backed provider (an optional dependency), and a ``RoutingProvider`` sends
each task role to its own model — a strong model for the coordinator (the
"head"), cheaper local models for the workers. See ``config.build_provider``.
"""

from .base import LLMProvider, Message, Role
from .config import build_provider, provider_from_spec, write_template
from .litellm_provider import LiteLLMProvider
from .routing import RoutingProvider
from .stub import StubProvider

__all__ = [
    "LLMProvider",
    "LiteLLMProvider",
    "Message",
    "Role",
    "RoutingProvider",
    "StubProvider",
    "build_provider",
    "provider_from_spec",
    "write_template",
]
