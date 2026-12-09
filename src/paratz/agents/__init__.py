"""Agents.

The architecture (see docs/architecture.md and research/08-project-merge.md)
is a persistent coordinator directing short-lived, single-objective worker
agents (XBOW-style). v0.1 ships one worker, the MapperAgent, which produces a
map of the target. Exploitation agents, validators, and consensus land in
later versions.
"""

from .base import Agent, AgentContext
from .crawler import CrawlerAgent, CrawlResult, DiscoveredForm
from .mapper import MapperAgent

__all__ = [
    "Agent",
    "AgentContext",
    "CrawlResult",
    "CrawlerAgent",
    "DiscoveredForm",
    "MapperAgent",
]
