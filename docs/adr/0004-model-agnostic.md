# ADR-0004: Model-agnostic via a provider interface

- Status: Accepted
- Date: 2026-12-03

## Context
There is "no permanent best model" (XBOW). Some closed providers also refuse or
interrupt offensive workloads (noted by Strix and Shannon). Users may need local
models for privacy or cost.

## Decision
Access models through a thin `LLMProvider` interface. Back it with **LiteLLM**
so any provider works (OpenAI, Anthropic, Bedrock, OpenRouter, local Ollama/vLLM).
Support **per-task routing** later (recon vs exploitation vs code understanding).
Ship a deterministic **StubProvider** for offline development and tests.

## Consequences
- No lock-in; local open-weight models (GLM, Qwen, DeepSeek, Kimi) are
  first-class.
- The core runs offline (stub) with no API key — important for CI and tests.
- Per-task routing and an internal model benchmark are future work.
