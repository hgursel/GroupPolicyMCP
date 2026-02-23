"""Shared utilities for GPO tool modules."""

from __future__ import annotations


def _gpo_identifier_ps(name: str | None, gpo_id: str | None) -> str:
    """Build the PowerShell identifier fragment for Get-GPO / Get-GPOReport.

    Args:
        name: GPO display name.
        gpo_id: GPO unique identifier (GUID).

    Returns:
        PowerShell parameter fragment, e.g. ``-Name 'My GPO'`` or ``-Guid '{...}'``.

    Raises:
        ValueError: If neither name nor gpo_id is provided.
    """
    if name:
        escaped = name.replace("'", "''")
        return f"-Name '{escaped}'"
    if gpo_id:
        clean = gpo_id.strip("{}")
        return f"-Guid '{clean}'"
    raise ValueError("Either 'name' or 'gpo_id' must be provided.")
