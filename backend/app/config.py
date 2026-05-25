"""
安全专家系统配置
"""
import os
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    APP_NAME: str = "安全专家系统"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"

    # 数据库
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite+aiosqlite:///./security_expert.db"
    )

    # JWT
    SECRET_KEY: str = os.getenv(
        "SECRET_KEY",
        os.urandom(32).hex()  # 自动生成随机密钥（开发环境）
    )
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440

    # ===== 知识库存储 =====
    # 存储后端: local / s3 / minio
    KB_STORAGE_BACKEND: str = os.getenv("KB_STORAGE_BACKEND", "local")
    # 本地存储路径
    KB_LOCAL_PATH: str = os.getenv("KB_LOCAL_PATH", "./knowledge_data")
    # S3/MinIO 配置
    KB_S3_ENDPOINT: str = os.getenv("KB_S3_ENDPOINT", "")
    KB_S3_BUCKET: str = os.getenv("KB_S3_BUCKET", "security-kb")
    KB_S3_ACCESS_KEY: str = os.getenv("KB_S3_ACCESS_KEY", "")
    KB_S3_SECRET_KEY: str = os.getenv("KB_S3_SECRET_KEY", "")
    KB_S3_REGION: str = os.getenv("KB_S3_REGION", "us-east-1")
    # 同步策略
    KB_AUTO_SYNC_ENABLED: bool = os.getenv("KB_AUTO_SYNC_ENABLED", "true").lower() == "true"
    KB_AUTO_SYNC_HOUR: int = int(os.getenv("KB_AUTO_SYNC_HOUR", "3"))  # 每天凌晨3点

    # AI 引擎
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "ollama")  # ollama / cloud
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "qwen2.5:14b")
    CLOUD_AI_BASE_URL: str = os.getenv("CLOUD_AI_BASE_URL", "https://api.deepseek.com/v1")
    CLOUD_AI_API_KEY: Optional[str] = os.getenv("CLOUD_AI_API_KEY")
    CLOUD_AI_MODEL: str = os.getenv("CLOUD_AI_MODEL", "deepseek-chat")

    # 采集配置
    SNMP_TIMEOUT: int = 5
    SNMP_RETRIES: int = 2
    SSH_TIMEOUT: int = 10
    COLLECTION_INTERVAL_SECONDS: int = 300  # 5分钟

    # Redis
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    # CVE 同步
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: Optional[str] = os.getenv("NVD_API_KEY")
    CVE_SYNC_INTERVAL_HOURS: int = 24

    # 攻击图
    ATTACK_GRAPH_MAX_DEPTH: int = 5
    ATTACK_GRAPH_REFRESH_HOURS: int = 6

    # 告警降噪
    ALERT_DEDUP_WINDOW_MINUTES: int = 15
    ALERT_CORRELATION_WINDOW_MINUTES: int = 30
    ALERT_NOISE_THRESHOLD: int = 10  # 窗口内超过N条同类型告警 → 触发降噪

    class Config:
        env_file = ".env"


settings = Settings()
