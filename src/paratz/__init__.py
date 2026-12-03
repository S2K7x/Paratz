"""Paratz: open-source, non-commercial AI penetration testing tool.

Paratz runs autonomous agents that map an authorized target, attempt to find
vulnerabilities, PROVE each one with a reproducible proof of concept, and help
fix it. See PLAN-DE-DEVELOPPEMENT.md for the development pipeline and
research/08-fusion-des-projets.md for what is reused from existing projects.

This v0.1 skeleton is intentionally safe: it ships no real exploitation. It
provides the foundation every later phase builds on — scope authorization,
rules of engagement, the findings model, SARIF export, an audit log, and the
coordinator/agent/sandbox/LLM interfaces.
"""

__version__ = "0.1.0"
