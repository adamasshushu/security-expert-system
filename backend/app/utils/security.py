"""
安全中间件 — 速率限制 + 请求体大小限制
"""
import time
import re
from collections import defaultdict
from fastapi import Request, HTTPException


# ========== 速率限制 ==========

# 简单的内存滑动窗口限制器
class RateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict = defaultdict(list)

    def check(self, key: str) -> bool:
        now = time.time()
        cutoff = now - self.window_seconds
        bucket = self._buckets[key]

        # 清理过期记录 + 限制桶大小防止内存泄漏
        cleaned = [t for t in bucket if t > cutoff]
        if len(cleaned) > self.max_requests * 2:
            cleaned = cleaned[-self.max_requests:]
        self._buckets[key] = cleaned

        if len(cleaned) >= self.max_requests:
            return False

        self._buckets[key].append(now)
        return True

    def cleanup(self):
        """定期清理过期桶，防止内存泄漏"""
        now = time.time()
        cutoff = now - self.window_seconds * 2
        expired = [k for k, v in self._buckets.items() if not any(t > cutoff for t in v)]
        for k in expired:
            del self._buckets[k]


# 不同端点的限速策略
login_limiter = RateLimiter(max_requests=10, window_seconds=60)    # 登录: 10/min
api_limiter = RateLimiter(max_requests=120, window_seconds=60)     # 普通API: 120/min
sync_limiter = RateLimiter(max_requests=5, window_seconds=300)     # 同步: 5/5min


async def rate_limit_middleware(request: Request, call_next):
    """速率限制中间件"""
    # 跳过健康检查
    if request.url.path in ("/health", "/"):
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    path = request.url.path

    # 选择限速器
    if "/auth/login" in path:
        limiter = login_limiter
        key = f"login:{client_ip}"
    elif "/sync/" in path:
        limiter = sync_limiter
        key = f"sync:{client_ip}"
    else:
        limiter = api_limiter
        key = f"api:{client_ip}"

    if not limiter.check(key):
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")

    return await call_next(request)


# ========== 输入验证 ==========

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)

HOSTNAME_PATTERN = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
)

VALID_DEVICE_TYPES = {
    "h3c_switch", "h3c_firewall", "h3c_router",
    "sangfor_firewall", "sangfor_vpn",
    "hikvision_camera", "hikvision_nvr",
    "server", "workstation", "router", "switch", "firewall",
}


def validate_ip(ip: str) -> bool:
    return bool(IP_PATTERN.match(ip))


def validate_hostname(hostname: str) -> bool:
    return bool(HOSTNAME_PATTERN.match(hostname)) and len(hostname) <= 253


def validate_device_type(dtype: str) -> bool:
    return dtype in VALID_DEVICE_TYPES
