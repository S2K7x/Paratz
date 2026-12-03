"""LLM provider abstraction.

Paratz is model-agnostic: tasks are routed to whatever model is configured,
via a thin interface. A later version wires this to LiteLLM so any provider
(OpenAI, Anthropic, local Ollama/vLLM, ...) works. v0.1 ships only a
deterministic stub so the tool runs offline, with no API key, in tests.
"""

from .base import LLMProvider, Message
from .stub import StubProvider

__all__ = ["LLMProvider", "Message", "StubProvider"]
