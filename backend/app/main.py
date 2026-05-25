"""
安全专家系统 — FastAPI 主入口
=============================
"""
import sys
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.requests import Request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import settings
from app.database import init_db, async_session_factory
from app.models.base import User


# ========== 初始化种子数据 ==========

async def seed_data():
    """初始化管理员 + 演示设备"""
    from app.utils.auth import get_password_hash
    from sqlalchemy import select

    async with async_session_factory() as db:
        # 管理员
        result = await db.execute(select(User).where(User.username == "admin"))
        if not result.scalar_one_or_none():
            admin = User(
                username="admin",
                real_name="安全管理员",
                password_hash=get_password_hash("admin123"),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            await db.flush()
            print("[种子数据] 管理员: admin/admin123")

        await db.commit()


# ========== 生命周期 ==========

@asynccontextmanager
async def lifespan(app: FastAPI):
    print(f"[启动] {settings.APP_NAME} v{settings.APP_VERSION}")
    await init_db()
    await seed_data()

    # 启动知识库自动同步后台任务
    import asyncio as _asyncio
    from app.services.knowledge.auto_sync import run_auto_sync_loop
    sync_task = _asyncio.create_task(run_auto_sync_loop())

    print("[启动] 就绪")
    yield

    # 关闭
    sync_task.cancel()
    try:
        await sync_task
    except _asyncio.CancelledError:
        pass
    print("[关闭] 停止")


# ========== 创建应用 ==========

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="网络安全专家系统 — 因果推理 · 攻击路径预测 · 自动化响应",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "https://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 安全头 + 速率限制
@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # 速率限制
    from app.utils.security import rate_limit_middleware
    return await rate_limit_middleware(request, call_next)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if "server" in response.headers:
        del response.headers["server"]
    return response


# ========== 注册路由 ==========

from app.routers import auth, devices, topology, alerts, policies, playbooks, expert, knowledge, hosts, ai

app.include_router(auth.router)
app.include_router(devices.router)
app.include_router(topology.router)
app.include_router(alerts.router)
app.include_router(policies.router)
app.include_router(playbooks.router)
app.include_router(expert.router)
app.include_router(knowledge.router)
app.include_router(hosts.router)
app.include_router(ai.router)


# ========== 根路径 ==========

@app.get("/")
async def root():
    return {
        "系统": settings.APP_NAME,
        "版本": settings.APP_VERSION,
        "模块": [
            "设备管理", "网络拓扑", "监控采集",
            "告警降噪", "根因分析", "攻击路径预测",
            "安全策略编排", "应急响应预案",
            "CVE知识库", "MITRE ATT&CK", "AI安全分析",
        ]
    }


@app.get("/health")
async def health():
    return {"status": "ok"}
