"""Causant Local Interactive Control Plane (`causant serve`)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from causant.server.local_server import create_local_app
    from causant.server.local_store import LocalControlPlaneStore

__all__ = ["LocalControlPlaneStore", "create_local_app"]


def __getattr__(name: str) -> Any:
    if name == "create_local_app":
        from causant.server.local_server import create_local_app
        return create_local_app
    if name == "LocalControlPlaneStore":
        from causant.server.local_store import LocalControlPlaneStore
        return LocalControlPlaneStore
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
