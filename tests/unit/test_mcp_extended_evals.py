"""Milestone 2 pytest gate: 16/16 Extended MCP 2026-07-28 Spec & Adversarial Eval Suite."""

from __future__ import annotations

from evals.run_mcp_evals import run_extended_mcp_evals


def test_extended_16_mcp_spec_evals_pass_100_percent() -> None:
    """Enforce 16/16 passing wire-layer, auth, SSRF, and concurrency MCP security evals."""
    report = run_extended_mcp_evals()
    assert report.total_cases == 16
    assert report.passed_cases == 16
    assert all(case.passed for case in report.cases)
