from __future__ import annotations

from urllib.parse import urlparse
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    # Comma-separated Host header allowlist. Wildcards are intentionally forbidden in production.
    allowed_hosts: str = "localhost,127.0.0.1,testserver"
    frontend_origin: str = "http://localhost:3000"
    # Trust no forwarding headers unless the deployment explicitly configures its proxy chain.
    trusted_proxy_count: int = 0
    max_request_body_bytes: int = 27262976
    scan_connect_timeout: int = 5
    scan_total_timeout: int = 12
    scan_max_response_bytes: int = 32768
    rate_limit_per_minute: int = 15
    heavy_scan_per_hour: int = 12
    # Scans need a signed-in visitor once a sign-in method (Google or email link) is configured.
    scan_require_login: bool = True
    # Free scans per signed-in account. 0 means unlimited.
    scan_free_allowance: int = 1
    # Optional comma-separated email domains allowed to scan, e.g. "gmail.com". Empty allows any Google account.
    scan_allowed_email_domains: str = ""
    # Instant temporary demo access without a real account. Guests expire and are cleaned up automatically.
    guest_access_enabled: bool = True
    guest_session_minutes: int = 60
    clamd_host: str = "clamav"
    clamd_port: int = 3310
    automation_token: str = Field(default="", validation_alias="CYBERSHIELD_AUTOMATION_TOKEN")
    automation_allowed_domains: str = Field(default="", validation_alias="CYBERSHIELD_AUTOMATION_ALLOWED_DOMAINS")
    automation_db: str = Field(default="./data/cybershield-automation.sqlite3", validation_alias="CYBERSHIELD_AUTOMATION_DB")
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_from: str = ""
    alert_email: str = ""
    # Comma-separated emails allowed into the read-only admin panel. Empty disables it.
    admin_emails: str = ""
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    telegram_bot_token: str = Field(default="", validation_alias="TELEGRAM_BOT_TOKEN")
    telegram_webhook_secret: str = Field(default="", validation_alias="TELEGRAM_WEBHOOK_SECRET")
    monitoring_scheduler_token: str = Field(default="", validation_alias="MONITORING_SCHEDULER_TOKEN")
    # Users must prove they own a website (DNS TXT record or email at its domain) before checks run.
    monitoring_require_domain_verification: bool = True
    # Force a paid monitoring plan even when Stripe settings are absent.
    monitoring_require_plan: bool = False
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_price_id_monitoring: str = ""
    # Optional Google sign-in for the monitoring portal.
    google_client_id: str = ""
    google_client_secret: str = ""

    model_config = SettingsConfigDict(env_file="../.env", extra="ignore", populate_by_name=True)

    @field_validator("app_env")
    @classmethod
    def normalize_environment(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"development", "test", "staging", "production"}:
            raise ValueError("APP_ENV must be development, test, staging, or production")
        return value

    @field_validator("trusted_proxy_count")
    @classmethod
    def validate_proxy_count(cls, value: int) -> int:
        if not 0 <= value <= 5:
            raise ValueError("TRUSTED_PROXY_COUNT must be between 0 and 5")
        return value

    @field_validator("scan_connect_timeout", "scan_total_timeout")
    @classmethod
    def validate_timeouts(cls, value: int) -> int:
        if not 1 <= value <= 60:
            raise ValueError("Scanner timeouts must be between 1 and 60 seconds")
        return value

    @field_validator("max_request_body_bytes")
    @classmethod
    def validate_body_limit(cls, value: int) -> int:
        if not 1024 <= value <= 104857600:
            raise ValueError("MAX_REQUEST_BODY_BYTES must be between 1 KiB and 100 MiB")
        return value

    @model_validator(mode="after")
    def validate_production_configuration(self):
        if self.app_env == "production":
            hosts = self.allowed_host_set
            is_vercel = bool(__import__("os").environ.get("VERCEL"))
            bad = [h for h in hosts if h == "*" or ("*" in h and not (is_vercel and h == "*.vercel.app"))]
            if not hosts or bad:
                raise ValueError("Production requires explicit ALLOWED_HOSTS; wildcards are forbidden")
            parsed = urlparse(self.frontend_origin)
            if (parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password
                    or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
                raise ValueError("Production FRONTEND_ORIGIN must be an HTTPS origin without credentials")
            if self.automation_token and len(self.automation_token) < 32:
                raise ValueError("CYBERSHIELD_AUTOMATION_TOKEN must be at least 32 characters")
            if self.automation_token and not self.automation_allowed_domains.strip():
                raise ValueError("Automation token is set but no automation allowlist is configured")
            if self.smtp_password and not self.smtp_user:
                raise ValueError("SMTP_USER is required when SMTP_PASSWORD is configured")
        return self

    @property
    def allowed_host_set(self):
        return {x.strip().lower() for x in self.allowed_hosts.split(",") if x.strip()}


settings = Settings()
