from __future__ import annotations

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_SECRET = "dev-insecure-secret-change-me"


class Settings(BaseSettings):
    app_name: str = "MirageNet API"
    app_env: str = "development"  # development | test | production
    database_url: str = "sqlite:///./miragenet.db"
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173,http://localhost:3000"

    # --- Phase 10: authentication / hardening -------------------------------------------------
    # AUTH_ENABLED unset -> auth is enforced in production, relaxed in development/test so the
    # simulator and the existing test-suite keep working without credentials.
    auth_enabled: bool | None = None
    secret_key: str = _INSECURE_SECRET
    token_ttl_minutes: int = 480
    admin_username: str = "admin"
    admin_password: str = ""
    demo_username: str = "demo"
    demo_password: str = ""   # set to publish a one-click analyst demo login (portfolio deployments)
    max_body_bytes: int = 1_048_576
    rate_limit_enabled: bool = True
    login_rate_per_minute: int = 10
    public_rate_per_minute: int = 300   # unauthenticated lure/canary endpoints, per client IP
    sensor_rate_per_minute: int = 3000  # authenticated sensor ingestion, per principal/IP
    auto_create_tables: bool = True     # set false in production and run `alembic upgrade head`
    redis_url: str = ""                 # enables cross-worker alert fan-out when set
    log_level: str = "INFO"
    log_json: bool = False
    metrics_token: str = ""

    # --- Phase 11: real sensors ---------------------------------------------------------------
    public_base_url: str = "http://127.0.0.1:8000"  # used to build canary URLs
    canary_dns_domain: str = ""                      # e.g. canary.example.com (DNS canaries)
    trusted_proxy_count: int = 0                     # reverse proxies in front of the API
    honey_host_id: str = "web-01"

    # --- Phase 12: detection quality ----------------------------------------------------------
    session_window_minutes: int = 15
    dedup_window_seconds: int = 60                   # applies to non-simulated sources only
    builtin_ua_allowlist: bool = True

    model_config = SettingsConfigDict(env_file=(".env", "../.env"), env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True)

    @field_validator("database_url")
    @classmethod
    def _normalise_database_url(cls, value: str) -> str:
        """Managed Postgres hosts hand out postgres:// URLs; SQLAlchemy needs the driver named."""
        for old in ("postgres://", "postgresql://"):
            if value.startswith(old):
                return "postgresql+psycopg://" + value[len(old):]
        return value

    @property
    def allowed_origins(self) -> list[str]:
        if self.cors_origins.strip() == "*":
            return ["*"]
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def auth_required(self) -> bool:
        if self.auth_enabled is None:
            return self.is_production
        return bool(self.auth_enabled)

    def production_problems(self) -> list[str]:
        """Return a list of misconfigurations that must block a production start-up."""
        problems: list[str] = []
        if not self.is_production:
            return problems
        placeholder = self.secret_key.lower().startswith(("change-me", "generate-with", "dev-"))
        if self.secret_key == _INSECURE_SECRET or len(self.secret_key) < 32 or placeholder:
            problems.append("SECRET_KEY must be set to a random value of at least 32 characters")
        if "*" in self.allowed_origins:
            problems.append("CORS_ORIGINS must list explicit origins (not '*') in production")
        if not self.auth_required:
            problems.append("AUTH_ENABLED=false is not allowed in production")
        if self.auth_required and (not self.admin_password or self.admin_password.lower().startswith("change-me")):
            problems.append("ADMIN_PASSWORD must be set so the first admin account can be created")
        return problems


settings = Settings()
