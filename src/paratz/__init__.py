"""Paratz: open-source, non-commercial AI penetration testing tool.

Paratz runs autonomous agents that map an authorized target, attempt to find
vulnerabilities, PROVE each one with a reproducible proof of concept, and help
fix it. See docs/DEVELOPMENT-PLAN.md for the development pipeline and
research/08-project-merge.md for what is reused from existing projects.

Every finding is proven before it is reported (EXPLOITED or nothing). As of
v0.3, Paratz proves SQL injection (boolean-differential oracle), IDOR
(cross-account differential), and reflected XSS (headless-browser execution),
with multi-agent consensus and cross-source de-duplication on top. The
foundation every phase builds on — scope authorization, rules of engagement,
the findings model, SARIF export, an audit log, and the
coordinator/agent/sandbox/LLM interfaces — is unchanged. Runs fully offline on
a deterministic stub; a hosted model head (per-task routing) is optional.
"""

__version__ = "0.3.0"
