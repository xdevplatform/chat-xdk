"""Key-storage connectors: where a user's new private keys are kept."""

from __future__ import annotations

import importlib
from typing import Callable

from .base import ConnectorError, KeyMaterial, KeyStorageConnector
from .directory import DirectoryConnector
from .juicebox import JuiceboxConnector

__all__ = [
    "ConnectorError",
    "DirectoryConnector",
    "JuiceboxConnector",
    "KeyMaterial",
    "KeyStorageConnector",
    "load_connector",
]


def load_connector(spec: str, *, juicebox: Callable[[], JuiceboxConnector]) -> KeyStorageConnector:
    """Build the connector a ``--connector`` value names.

    - ``juicebox``: the default, built by ``juicebox()`` so it shares the
      run's PIN provider.
    - ``directory:/path``: the example directory connector.
    - ``module:Class``: your own connector, imported and called with no
      arguments; it reads its settings from its own environment or files.
    """
    name, _, argument = spec.partition(":")
    if name == "juicebox" and not argument:
        return juicebox()
    if name == "directory":
        return DirectoryConnector(argument)
    if not argument:
        raise ConnectorError(
            f"unknown connector {spec!r}: use juicebox, directory:/path or module:Class"
        )
    try:
        factory = getattr(importlib.import_module(name), argument)
    except (ImportError, AttributeError) as err:
        raise ConnectorError(f"cannot load connector {spec!r}: {err}") from None
    connector = factory()
    if not isinstance(connector, KeyStorageConnector):
        raise ConnectorError(f"{spec!r} is not a KeyStorageConnector")
    return connector
