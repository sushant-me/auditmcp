"""Typed errors for the signed call layer."""

from __future__ import annotations

from ..errors import AuditMcpError


class CallLayerError(AuditMcpError):
    """Base error for capability, taint, policy, and audit failures."""

    exit_code = 2


class TaintError(CallLayerError):
    """Invalid taint input or a forbidden taint downgrade."""


class CallPolicyError(CallLayerError):
    """Malformed, unsigned, or mismatched call policy."""


class TokenError(CallLayerError):
    """Malformed, expired, forged, or over-broad capability token."""


class TaintStoreError(CallLayerError):
    """Malformed, tampered, or cross-session shared taint state."""


class AuditChainError(CallLayerError):
    """Malformed or tampered audit chain or signed head."""


class ProxyError(CallLayerError):
    """Fail-closed transport or enforcement error."""
