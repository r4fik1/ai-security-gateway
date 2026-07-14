"""
Centralized configuration (environment variables and security parameters).

Provider keys are resolved by LiteLLM from the environment; Threat/DLP
thresholds are configurable for reproducible experiments in the thesis.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Gateway startup parameters.

    Attributes:
        gateway_cors_origins: CSV of origins allowed for CORS (playground).
        threat_max_prompt_chars: After sanitization, maximum length (layer 2).
        estimated_cost_per_1k_tokens_usd: Simulated cost for B2B metrics.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gateway_cors_origins: str = "http://localhost:8501,http://127.0.0.1:8501"
    threat_max_prompt_chars: int = 1000
    estimated_cost_per_1k_tokens_usd: float = 0.002

    @property
    def cors_origins_list(self) -> list[str]:
        """CORS origins as a list."""
        return [o.strip() for o in self.gateway_cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    """Singleton configuration instance (cached per process)."""
    return Settings()
