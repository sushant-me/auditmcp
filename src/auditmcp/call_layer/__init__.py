"""Signed, taint-aware capability verification for MCP tool calls."""

from .taint import ORIGINS, TaintEngine, TaintState

__all__ = ["ORIGINS", "TaintEngine", "TaintState"]
