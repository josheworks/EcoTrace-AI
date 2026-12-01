"""Extensible provider registry (plugin-friendly, no hardcoded fallback order)."""

from __future__ import annotations

from importlib import metadata as importlib_metadata
from typing import Callable, Dict, List, Optional

from ecotrace.providers.base import BaseProvider


class ProviderRegistry:
    """Registry for built-in and custom/plugin provider adapters."""

    def __init__(self) -> None:
        self._providers: Dict[str, BaseProvider] = {}
        self._aliases: Dict[str, str] = {}
        self._factories: Dict[str, Callable[[], BaseProvider]] = {}

    def register(
        self,
        provider: BaseProvider,
        *,
        aliases: Optional[List[str]] = None,
    ) -> None:
        """Register a provider instance and any aliases."""
        canonical = provider.name.lower().strip()
        self._providers[canonical] = provider
        all_aliases = list(getattr(provider, "aliases", ())) + (aliases or [])
        for alias in all_aliases:
            clean = alias.lower().strip()
            if clean and clean != canonical:
                self._aliases[clean] = canonical

    def register_factory(
        self,
        name: str,
        factory: Callable[[], BaseProvider],
        *,
        aliases: Optional[List[str]] = None,
    ) -> None:
        """Register a lazy provider factory."""
        canonical = name.lower().strip()
        self._factories[canonical] = factory
        for alias in aliases or []:
            clean = alias.lower().strip()
            if clean and clean != canonical:
                self._aliases[clean] = canonical

    def resolve_name(self, name: str) -> str:
        clean = name.lower().strip()
        return self._aliases.get(clean, clean)

    def has(self, name: str) -> bool:
        canonical = self.resolve_name(name)
        return canonical in self._providers or canonical in self._factories

    def get(self, name: str) -> BaseProvider:
        """Resolve a registered provider or return GenericProvider fallback."""
        from ecotrace.providers.generic import GenericProvider

        canonical = self.resolve_name(name)
        if canonical in self._providers:
            return self._providers[canonical]
        if canonical in self._factories:
            instance = self._factories[canonical]()
            self._providers[canonical] = instance
            return instance
        return GenericProvider(provider_name=name)

    def list_providers(self) -> List[str]:
        """Return sorted canonical names of registered providers."""
        return sorted(set(self._providers.keys()) | set(self._factories.keys()))

    def discover_entry_points(self, group: str = "ecotrace.providers") -> int:
        """Discover and register external provider plugins via Python entry points."""
        loaded = 0
        try:
            eps = importlib_metadata.entry_points()
            selected = eps.select(group=group) if hasattr(eps, "select") else eps.get(group, [])
            for ep in selected:
                obj = ep.load()
                provider = obj() if callable(obj) else obj
                if isinstance(provider, BaseProvider):
                    self.register(provider)
                    loaded += 1
        except Exception:
            pass
        return loaded
