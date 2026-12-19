"""
Control-Plane AI Provider Registry (Phase 8 — Section 6).

Design guarantees:
- Centralized registration and instantiation of approved AI providers ONLY.
- Rejects unknown providers, disabled AI runtime (`ai_enabled=False`), unauthorized endpoint hosts,
  and incompatible configurations (Fail-Closed).
- Prevents scan evidence, knowledge text, or user-supplied URLs from altering provider/endpoint selection.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Tuple
from urllib.parse import urlsplit

from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.providers.base import AIProviderInterface, FakeAIProvider
from core.ai_analysis.providers.config import ProviderRuntimeSettings
from core.ai_analysis.providers.errors import ProviderError

ProviderFactory = Callable[..., AIProviderInterface]


class ProviderRegistry:
    """
    Control-Plane registry mapping approved provider names to adapter factories.
    """

    def __init__(self) -> None:
        self._factories: Dict[str, ProviderFactory] = {}
        self._allowed_hosts_by_provider: Dict[str, Tuple[str, ...]] = {}

    def register_provider(
        self,
        provider_name: str,
        factory: ProviderFactory,
        *,
        allowed_hosts: Tuple[str, ...] = (),
    ) -> None:
        norm = provider_name.strip().lower()
        if not norm:
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                "Provider name cannot be blank.",
                provider_name="registry",
            )
        self._factories[norm] = factory
        self._allowed_hosts_by_provider[norm] = tuple(h.strip().lower() for h in allowed_hosts if h.strip())

    def list_registered_providers(self) -> Tuple[str, ...]:
        return tuple(sorted(self._factories.keys()))

    def is_registered(self, provider_name: str) -> bool:
        return provider_name.strip().lower() in self._factories

    def create_provider(
        self,
        settings: ProviderRuntimeSettings,
        *,
        allow_disabled_for_inspection: bool = False,
        **adapter_kwargs: Any,
    ) -> AIProviderInterface:
        """
        Validates Control-Plane settings, provider registration, endpoint allowlist, and
        activation status before instantiating the provider adapter.
        """
        if settings.control_plane_source != "control_plane":
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                "Provider settings must originate from trusted control_plane.",
                provider_name=settings.provider_name,
                reason_codes=("UNTRUSTED_SETTINGS_SOURCE",),
            )

        norm_name = settings.provider_name.strip().lower()
        if norm_name not in self._factories:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_NOT_CONFIGURED,
                f"Unknown or unregistered AI provider: {settings.provider_name!r}.",
                provider_name=settings.provider_name,
                reason_codes=("UNKNOWN_PROVIDER",),
            )

        if not settings.ai_enabled and not allow_disabled_for_inspection:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_NOT_CONFIGURED,
                f"AI provider {norm_name!r} is disabled by default (ISAE_AI_ENABLED=false).",
                provider_name=norm_name,
                reason_codes=("AI_DISABLED_BY_DEFAULT",),
            )

        # Enforce endpoint host allowlist on Control Plane
        allowed_hosts = self._allowed_hosts_by_provider.get(norm_name, ())
        if allowed_hosts:
            parsed = urlsplit(settings.endpoint_base_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme.lower() != "https" or host not in allowed_hosts:
                raise ProviderError(
                    ProviderErrorCode.CONFIGURATION_ERROR,
                    f"Endpoint {settings.endpoint_base_url!r} violates allowlist for provider {norm_name!r}.",
                    provider_name=norm_name,
                    reason_codes=("UNAUTHORIZED_PROVIDER_ENDPOINT",),
                )

        factory = self._factories[norm_name]
        return factory(settings=settings, **adapter_kwargs)


def create_default_provider_registry() -> ProviderRegistry:
    """
    Constructs the default Phase 8 `ProviderRegistry` with `gemini` and isolated `fake` providers.
    """
    from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter

    reg = ProviderRegistry()
    reg.register_provider(
        "gemini",
        GeminiProviderAdapter,
        allowed_hosts=("generativelanguage.googleapis.com",),
    )
    reg.register_provider(
        "fake",
        FakeAIProvider,
        allowed_hosts=(),
    )
    return reg
