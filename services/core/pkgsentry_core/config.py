from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql://pkgsentry:pkgsentry@localhost:5433/pkgsentry"
    s3_endpoint: str | None = "http://localhost:9000"  # None -> AWS default (R2 sets its own)
    s3_bucket: str = "pkgsentry"
    s3_access_key: str = "minioadmin"
    s3_secret_key: str = "minioadmin"
    sentry_dsn: str | None = None
    resend_api_key: str | None = None
    alert_from_email: str = "alerts@pkgsentry.dev"
    # server-to-server token: the web app (after GitHub OAuth) and the GitHub App call the API with it
    api_internal_token: str = "dev-internal-token"
    admin_users: str = "krishbansalofficial"  # comma-separated GitHub logins allowed to label alerts
    alert_threshold: float = 0.5
    cors_origins: str = "http://localhost:3000"
    sandbox_image: str = "pkgsentry-sandbox:latest"
    sandbox_timeout_s: int = 120
    model_dir: str = "ml/models/current"
    bluesky_handle: str | None = None
    bluesky_app_password: str | None = None
    public_base_url: str = "http://localhost:3000"


@lru_cache
def settings() -> Settings:
    return Settings()
