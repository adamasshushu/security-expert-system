"""
知识库存储后端 — 支持本地文件系统 / AWS S3 / MinIO / 分布式存储

配置方式 (config.yaml 或环境变量):
  KB_STORAGE_BACKEND = local | s3 | minio
  KB_LOCAL_PATH = ./knowledge_data
  KB_S3_ENDPOINT = https://s3.amazonaws.com  (或 http://minio:9000)
  KB_S3_BUCKET = security-kb
  KB_S3_ACCESS_KEY = AKIA...
  KB_S3_SECRET_KEY = ...
"""
import os
import json
import gzip
import shutil
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, BinaryIO


class StorageBackend(ABC):
    """存储后端抽象基类"""

    @abstractmethod
    async def save(self, key: str, data: bytes, metadata: Optional[Dict] = None) -> str:
        """保存数据，返回存储路径/URI"""
        ...

    @abstractmethod
    async def load(self, key: str) -> Optional[bytes]:
        """加载数据"""
        ...

    @abstractmethod
    async def delete(self, key: str) -> bool:
        """删除数据"""
        ...

    @abstractmethod
    async def list(self, prefix: str = "") -> list:
        """列出 key"""
        ...

    @abstractmethod
    async def exists(self, key: str) -> bool:
        """检查是否存在"""
        ...


# ============================
# 本地文件系统后端
# ============================

class LocalStorage(StorageBackend):
    """本地文件系统存储"""

    def __init__(self, base_path: str = "./knowledge_data"):
        self.base_path = Path(base_path).resolve()
        self.base_path.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, key: str) -> Path:
        """防止路径穿越攻击"""
        if not key or '\x00' in key or key in ('.', '..'):
            raise ValueError(f"Invalid key: {key!r}")
        safe = self.base_path / key
        resolved = safe.resolve()
        if not str(resolved).startswith(str(self.base_path)):
            raise ValueError(f"Invalid key (path traversal): {key}")
        return resolved

    async def save(self, key: str, data: bytes, metadata: Optional[Dict] = None) -> str:
        path = self._safe_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)

        # 压缩存储 (JSON/text 数据)
        if key.endswith(('.json', '.xml', '.txt', '.stix')):
            path = path.with_suffix(path.suffix + '.gz')
            with gzip.open(path, 'wb', compresslevel=6) as f:
                f.write(data)
        else:
            path.write_bytes(data)

        # 保存元数据
        if metadata:
            meta_path = path.with_suffix('.meta.json')
            meta_path.write_text(json.dumps({
                **metadata,
                "stored_at": datetime.now(timezone.utc).isoformat(),
                "size_bytes": len(data),
            }))

        return str(path)

    async def load(self, key: str) -> Optional[bytes]:
        path = self._safe_path(key)
        # 先尝试压缩版本
        gz_path = path.with_suffix(path.suffix + '.gz')
        if gz_path.exists():
            with gzip.open(gz_path, 'rb') as f:
                return f.read()
        if path.exists():
            return path.read_bytes()
        return None

    async def delete(self, key: str) -> bool:
        path = self._safe_path(key)
        deleted = False
        for p in [path, path.with_suffix(path.suffix + '.gz'), path.with_suffix('.meta.json')]:
            if p.exists():
                p.unlink()
                deleted = True
        return deleted

    async def list(self, prefix: str = "") -> list:
        search_dir = self._safe_path(prefix) if prefix else self.base_path
        if not search_dir.exists():
            return []
        results = []
        for f in search_dir.rglob("*"):
            if f.is_file() and not f.name.endswith('.meta.json'):
                rel = f.relative_to(self.base_path)
                results.append(str(rel))
        return results

    async def exists(self, key: str) -> bool:
        path = self._safe_path(key)
        return path.exists() or path.with_suffix(path.suffix + '.gz').exists()


# ============================
# S3 / MinIO 后端
# ============================

class S3Storage(StorageBackend):
    """S3 兼容存储 (AWS S3 / MinIO / 任意 S3-compatible)"""

    def __init__(
        self,
        endpoint: str = "",
        bucket: str = "security-kb",
        access_key: str = "",
        secret_key: str = "",
        region: str = "us-east-1",
        use_ssl: bool = True,
    ):
        self.bucket = bucket
        self.endpoint = endpoint
        self.region = region
        self.access_key = access_key
        self.secret_key = secret_key
        self.use_ssl = use_ssl
        self._client = None

    async def _get_client(self):
        """延迟初始化 S3 客户端"""
        if self._client is None:
            try:
                import aioboto3
                session = aioboto3.Session()
                kwargs = {
                    "service_name": "s3",
                    "region_name": self.region,
                    "aws_access_key_id": self.access_key,
                    "aws_secret_access_key": self.secret_key,
                }
                if self.endpoint:
                    kwargs["endpoint_url"] = (
                        f"{'https' if self.use_ssl else 'http'}://{self.endpoint}"
                    )
                self._client = await session.client(**kwargs).__aenter__()
            except ImportError:
                raise ImportError(
                    "S3 存储需要安装 aioboto3: pip install aioboto3"
                )
        return self._client

    async def save(self, key: str, data: bytes, metadata: Optional[Dict] = None) -> str:
        client = await self._get_client()
        extra = {}
        if metadata:
            extra["Metadata"] = {k: str(v) for k, v in metadata.items()}
        await client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ContentType="application/octet-stream",
            **extra,
        )
        endpoint_str = f"{self.endpoint}" if self.endpoint else "s3.amazonaws.com"
        return f"s3://{self.bucket}/{key}"

    async def load(self, key: str) -> Optional[bytes]:
        client = await self._get_client()
        try:
            resp = await client.get_object(Bucket=self.bucket, Key=key)
            return await resp["Body"].read()
        except Exception:
            return None

    async def delete(self, key: str) -> bool:
        client = await self._get_client()
        try:
            await client.delete_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:
            return False

    async def list(self, prefix: str = "") -> list:
        client = await self._get_client()
        try:
            resp = await client.list_objects_v2(Bucket=self.bucket, Prefix=prefix)
            return [obj["Key"] for obj in resp.get("Contents", [])]
        except Exception:
            return []

    async def exists(self, key: str) -> bool:
        client = await self._get_client()
        try:
            await client.head_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:
            return False


# ============================
# 工厂函数
# ============================

_storage_instance: Optional[StorageBackend] = None


def get_storage() -> StorageBackend:
    """获取存储后端单例"""
    global _storage_instance
    if _storage_instance is not None:
        return _storage_instance

    from app.config import settings

    backend = settings.KB_STORAGE_BACKEND

    if backend == "s3":
        _storage_instance = S3Storage(
            endpoint=settings.KB_S3_ENDPOINT,
            bucket=settings.KB_S3_BUCKET,
            access_key=settings.KB_S3_ACCESS_KEY,
            secret_key=settings.KB_S3_SECRET_KEY,
            region=settings.KB_S3_REGION,
        )
    elif backend == "minio":
        _storage_instance = S3Storage(
            endpoint=settings.KB_S3_ENDPOINT,
            bucket=settings.KB_S3_BUCKET,
            access_key=settings.KB_S3_ACCESS_KEY,
            secret_key=settings.KB_S3_SECRET_KEY,
            use_ssl=False,  # MinIO 通常内网 HTTP
        )
    else:
        # 默认: 本地存储
        _storage_instance = LocalStorage(base_path=settings.KB_LOCAL_PATH)

    return _storage_instance


async def reset_storage():
    """重置存储实例 (用于测试/配置更新)"""
    global _storage_instance
    _storage_instance = None
