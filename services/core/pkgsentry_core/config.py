from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRETS = {"api_internal_token": "dev-internal-token", "s3_secret_key": "minioadmin"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    env: str = "dev"  # set ENV=production in deployments

    database_url: str = "postgresql://pkgsentry:pkgsentry@localhost:5433/pkgsentry"
    s3_endpoint: str | None = "http://localhost:9000"  # None -> AWS default (R2 sets its own)
    s3_bucket: str = "pkgsentry"
    s3_access_key: str = "minioadmin"
    s3_secret_key: str = "minioadmin"  # noqa: S105  # local dev default; refused outside env=dev
    sentry_dsn: str | None = None
    resend_api_key: str | None = None
    alert_from_email: str = "alerts@pkgsentry.dev"
    # server-to-server token: the web app (after GitHub OAuth) and the GitHub App call the API with it
    api_internal_token: str = "dev-internal-token"  # noqa: S105  # local dev default; refused outside env=dev
    admin_users: str = "krishbansalofficial"  # comma-separated GitHub logins allowed to label alerts
    alert_threshold: float = 0.5
    cors_origins: str = "http://localhost:3000"
    sandbox_image: str = "pkgsentry-sandbox:latest"
    sandbox_timeout_s: int = 120
    # when the worker itself runs in a container and starts sibling sandbox containers via the docker socket,
    # scratch dirs must live on a path that is identical on host and worker (see docker-compose.yml)
    work_dir: str | None = None
    model_dir: str = "ml/models/current"
    bluesky_handle: str | None = None
    bluesky_app_password: str | None = None
    public_base_url: str = "http://localhost:3000"

    def assert_production_safe(self) -> None:
        if self.env != "dev":
            bad = [k for k, v in DEV_SECRETS.items() if getattr(self, k) == v]
            if bad:
                raise RuntimeError(f"refusing to start with dev default secrets: {bad}")


@lru_cache
def settings() -> Settings:
    return Settings()
