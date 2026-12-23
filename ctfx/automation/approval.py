"""Decide whether an action may go ahead. Only the runner calls this, for every run."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ctfx.config.models import ActionPermissions, Permission


@dataclass(frozen=True)
class ApprovalRequest:
    tool: str
    operation: str
    action: str
    argv: tuple[str, ...]


# Asks the person at the keyboard. AI code must never be given to the runner as an approver.
Approver = Callable[[ApprovalRequest], bool]


def refuse(_request: ApprovalRequest) -> bool:
    """The default when nobody can be asked."""
    return False


def decide(request: ApprovalRequest, permissions: ActionPermissions, ask: Approver) -> str:
    """Return ``auto``, ``approved``, ``refused`` or ``denied``."""
    permission = getattr(permissions, request.action, Permission.DENY)
    if permission is Permission.DENY:
        return "denied"
    if permission is Permission.AUTO:
        return "auto"
    # Anything but a plain True is a refusal.
    return "approved" if ask(request) is True else "refused"
