"""Validated application settings loaded from the process environment and .env."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from dotenv import dotenv_values


class SettingsError(ValueError):
    """Raised when an environment setting is missing or outside safe bounds."""


@dataclass(frozen=True)
class Settings:
    """Global model, retry, sandbox, output, and persistence configuration."""

    openai_api_key: str | None = field(default=None, repr=False)
    anthropic_api_key: str | None = field(default=None, repr=False)
    google_api_key: str | None = field(default=None, repr=False)
    planner_provider: str | None = None
    worker_provider: str | None = None
    planner_model: str | None = None
    worker_model: str | None = None
    max_retries: int = 3
    sandbox_timeout_seconds: int = 120
    max_output_chars: int = 2_000
    database_path: str = "workspace/artex_memory.sqlite3"
    max_iterations: int = 10
    scope_path: str = "config/scope.yaml"
    sandbox_image: str = "artex-lite-sandbox:latest"
    host_tools_sdk_path: str | None = None
    openai_base_url: str | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls, env_file: str | Path | None = ".env",
                 environ: Mapping[str, str] | None = None) -> "Settings":
        """Read settings from an optional dotenv file, overridden by environment.

        Args:
            env_file: Optional dotenv path. Missing files are allowed so dry-run
                and unit tests can use explicit environment values.
            environ: Environment mapping to use instead of ``os.environ``.

        Returns:
            A validated Settings object. Secret key fields are hidden from repr.

        Raises:
            SettingsError: If integer values are malformed or exceed bounds.

        Example:
            ``settings = Settings.from_env(".env")``
        """
        file_values: dict[str, str] = {}
        if env_file is not None and Path(env_file).is_file():
            file_values = {key: value for key, value in dotenv_values(env_file).items() if value is not None}
        merged = {**file_values, **dict(environ if environ is not None else os.environ)}

        def value(name: str, default: str | None = None) -> str | None:
            raw = merged.get(name, default)
            return raw.strip() if isinstance(raw, str) and raw.strip() else None

        def integer(name: str, default: int, minimum: int, maximum: int) -> int:
            raw = value(name, str(default))
            try:
                parsed = int(raw) if raw is not None else default
            except ValueError as exc:
                raise SettingsError(f"{name} must be an integer") from exc
            if not minimum <= parsed <= maximum:
                raise SettingsError(f"{name} must be between {minimum} and {maximum}")
            return parsed

        provider = (value("LLM_PROVIDER") or "openai").lower()
        planner_provider = (value("PLANNER_PROVIDER") or provider).lower()
        worker_provider = (value("WORKER_PROVIDER") or provider).lower()
        supported = {"openai", "anthropic", "google_genai"}
        for name, selected in (("PLANNER_PROVIDER", planner_provider), ("WORKER_PROVIDER", worker_provider)):
            if selected not in supported:
                raise SettingsError(f"{name} must be one of: {', '.join(sorted(supported))}")

        return cls(
            openai_api_key=value("OPENAI_API_KEY"),
            openai_base_url=value("OPENAI_BASE_URL"),
            anthropic_api_key=value("ANTHROPIC_API_KEY"),
            google_api_key=value("GOOGLE_API_KEY"),
            planner_provider=planner_provider,
            worker_provider=worker_provider,
            planner_model=value("PLANNER_MODEL", "gpt-4o-mini"),
            worker_model=value("WORKER_MODEL", "gpt-4o-mini"),
            max_retries=integer("MAX_RETRIES", 3, 0, 3),
            sandbox_timeout_seconds=integer("SANDBOX_TIMEOUT_SECONDS", 120, 1, 3_600),
            max_output_chars=integer("MAX_OUTPUT_CHARS", 2_000, 1, 2_000),
            database_path=value("DATABASE_PATH", "workspace/artex_memory.sqlite3") or "workspace/artex_memory.sqlite3",
            max_iterations=integer("MAX_ITERATIONS", 10, 1, 1_000),
            scope_path=value("SCOPE_PATH", "config/scope.yaml") or "config/scope.yaml",
            sandbox_image=value("SANDBOX_IMAGE", "artex-lite-sandbox:latest") or "artex-lite-sandbox:latest",
            host_tools_sdk_path=value("HOST_TOOLS_SDK_PATH"),
        )

    def api_key_for(self, provider: str | None) -> str | None:
        """Return the configured API key for one supported model provider."""
        return {"openai": self.openai_api_key,
                "anthropic": self.anthropic_api_key,
                "google_genai": self.google_api_key}.get(provider or "")

    def model_config(self, role: str) -> tuple[str, str, str]:
        """Return provider, model name, and non-empty key for Planner or Worker."""
        normalized_role = role.lower()
        if normalized_role == "planner":
            provider, model = self.planner_provider, self.planner_model
        elif normalized_role == "worker":
            provider, model = self.worker_provider, self.worker_model
        else:
            raise SettingsError("role must be planner or worker")
        if not provider or not model:
            raise SettingsError(f"{normalized_role} provider and model must be configured")
        api_key = self.api_key_for(provider)
        if not api_key:
            raise SettingsError(f"API key for {provider} is not configured")
        return provider, model, api_key
