from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "Sentinel X"
    APP_VERSION: str = "0.3.0"
    ENVIRONMENT: str = "development"
    API_V1_PREFIX: str = "/api/v1"

    POSTGRES_USER: str = "sentinel"
    POSTGRES_PASSWORD: str
    POSTGRES_DB: str = "sentinel_db"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432

    REDIS_PASSWORD: str
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379

    SENTINEL_ADMIN_API_KEY: str | None = None
    SENTINEL_ANALYST_API_KEY: str | None = None
    SENTINEL_INGEST_API_KEY: str | None = None
    API_RATE_LIMIT_PER_MINUTE: int = 120

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
    )

    @property
    def DATABASE_URL(self) -> str:
        from urllib.parse import quote_plus

        password = quote_plus(self.POSTGRES_PASSWORD)
        return (
            f"postgresql+psycopg://{self.POSTGRES_USER}:"
            f"{password}@{self.POSTGRES_HOST}:"
            f"{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )


settings = Settings()
