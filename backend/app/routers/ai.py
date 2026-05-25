"""
AI 模型管理 & 对话 API
"""
import httpx
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.database import get_db
from app.utils.auth import get_current_user
from app.services.llm import llm
from app.models.base import (
    HostAlert, HostVulnerability, SuspiciousProcess, MalwareScanResult,
    Alert, Device, HostInfo,
)

router = APIRouter(prefix="/api/ai", tags=["AI模型"])


# ========== 请求模型 ==========

class ModelConfigRequest(BaseModel):
    provider: str = "ollama"  # ollama / cloud
    base_url: str = "http://localhost:11434"
    model: str = "qwen2.5:7b"
    api_key: Optional[str] = None

class PullModelRequest(BaseModel):
    model_name: str

class ChatRequest(BaseModel):
    message: str
    temperature: float = 0.7
    max_tokens: int = 2048

class SecurityAnalysisRequest(BaseModel):
    context_type: str = "alert"  # alert / vuln / process / malware / overview
    context_id: Optional[int] = None
    question: Optional[str] = None


# ========== 模型管理 ==========

@router.get("/models")
async def list_models(current_user: dict = Depends(get_current_user)):
    """列出 Ollama 已安装模型 + 当前配置"""
    ollama_ok = await llm.ollama_check_health()
    ollama_models = await llm.ollama_list_models() if ollama_ok else []

    return {
        "ollama_status": "online" if ollama_ok else "offline",
        "ollama_models": ollama_models,
        "current": {
            "provider": llm.provider,
            "base_url": llm.base_url,
            "model": llm.model,
            "has_api_key": bool(llm.api_key),
        },
    }


@router.post("/models/pull")
async def pull_model(
    req: PullModelRequest,
    current_user: dict = Depends(get_current_user),
):
    """拉取 Ollama 模型 (异步后台)"""
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="无权限")

    # 验证模型名格式 (防止注入)
    import re
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9._\-:]{0,127}$', req.model_name):
        raise HTTPException(status_code=400, detail="无效的模型名格式")

    import asyncio

    # 启动后台拉取
    async def _pull():
        progress_lines = []
        async for line in llm.ollama_pull_model(req.model_name):
            progress_lines.append(line)
        return progress_lines

    try:
        progress = await asyncio.wait_for(_pull(), timeout=600)
        return {"status": "completed", "model": req.model_name, "progress_count": len(progress)}
    except asyncio.TimeoutError:
        return {"status": "timeout", "model": req.model_name, "message": "拉取超时，请检查网络或稍后重试"}
    except Exception:
        raise HTTPException(status_code=500, detail="模型拉取失败，请检查网络或模型名")


@router.post("/config")
async def save_config(
    req: ModelConfigRequest,
    current_user: dict = Depends(get_current_user),
):
    """保存当前使用的模型配置（运行时切换）"""
    if current_user.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="无权限")

    # SSRF 防护: 禁止内网地址
    import re
    from urllib.parse import urlparse
    parsed = urlparse(req.base_url)
    hostname = parsed.hostname or ""
    blocked_prefixes = ("127.", "10.", "172.16.", "172.17.", "172.18.",
                        "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                        "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                        "172.29.", "172.30.", "172.31.", "192.168.", "0.", "localhost")
    if any(hostname.startswith(p) for p in blocked_prefixes):
        raise HTTPException(status_code=400, detail="不允许使用内网地址")
    if not parsed.scheme in ("http", "https"):
        raise HTTPException(status_code=400, detail="仅支持 http/https 协议")

    llm.reload(
        provider=req.provider,
        base_url=req.base_url,
        model=req.model,
        api_key=req.api_key or "",
    )

    # 验证连接
    if req.provider == "ollama":
        ok = await llm.ollama_check_health()
        if not ok:
            raise HTTPException(status_code=400, detail="Ollama 服务连接失败，请确认已启动")

    return {
        "status": "ok",
        "provider": llm.provider,
        "model": llm.model,
        "base_url": llm.base_url,
    }


# ========== 通用对话 ==========

@router.post("/chat")
async def chat(
    req: ChatRequest,
    current_user: dict = Depends(get_current_user),
):
    """通用 AI 对话"""
    if not llm.base_url:
        raise HTTPException(status_code=400, detail="请先配置 AI 模型")

    try:
        result = await llm.chat(
            messages=[{"role": "user", "content": req.message}],
            temperature=req.temperature,
            max_tokens=req.max_tokens,
        )
        return result
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=400, detail="云端 API 认证失败，请检查 API Key 是否正确")
        raise HTTPException(status_code=502, detail=f"AI 服务调用失败: {e.response.status_code}")
    except httpx.ConnectError:
        raise HTTPException(status_code=502, detail="无法连接到 AI 服务，请检查 API 地址")
    except Exception:
        raise HTTPException(status_code=500, detail="AI 调用失败，请检查模型配置")


# ========== 安全分析 ==========

@router.post("/analyze")
async def security_analyze(
    req: SecurityAnalysisRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """安全专项分析：告警解读 / 漏洞分析 / 威胁研判 / 全局态势"""
    if not llm.base_url:
        raise HTTPException(status_code=400, detail="请先配置 AI 模型")

    context_text = await _build_context(req, db)
    if not context_text:
        raise HTTPException(status_code=404, detail="未找到关联数据")

    question = req.question or "请分析以上安全事件，评估威胁等级并给出处置建议"

    system_prompt = """你是一个资深网络安全专家。请基于提供的安全上下文进行分析，要求：
1. 评估威胁等级和紧急程度
2. 分析可能的攻击链和影响范围
3. 给出具体可操作的处置步骤
4. 如适用，引用 MITRE ATT&CK 技术ID

请用中文回答，条理清晰。"""

    try:
        result = await llm.chat(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"安全上下文:\n{context_text}\n\n{question}"},
            ],
            temperature=0.3,
            max_tokens=2048,
        )
        return result
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=400, detail="云端 API 认证失败，请检查 API Key 是否正确")
        raise HTTPException(status_code=502, detail=f"AI 服务调用失败: {e.response.status_code}")
    except httpx.ConnectError:
        raise HTTPException(status_code=502, detail="无法连接到 AI 服务，请检查 API 地址")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"分析失败: {str(e)}")


async def _build_context(req: SecurityAnalysisRequest, db: AsyncSession):
    """构建安全分析上下文"""
    cid = req.context_id
    ctx_type = req.context_type

    if ctx_type == "alert" and cid:
        # 主机告警
        r = await db.execute(select(HostAlert).where(HostAlert.id == cid))
        alert = r.scalar_one_or_none()
        if alert:
            return f"[主机告警] 标题: {alert.title}\n类型: {alert.alert_type}\n严重度: {alert.severity}\n描述: {alert.description}\n状态: {alert.status}"

        # 网络设备告警
        r = await db.execute(select(Alert).where(Alert.id == cid))
        alert = r.scalar_one_or_none()
        if alert:
            return f"[网络告警] 标题: {alert.title}\n严重度: {alert.severity}\n描述: {alert.description}\n攻击阶段: {alert.attack_stage or '未知'}\n设备ID: {alert.device_id}"

    elif ctx_type == "vuln" and cid:
        r = await db.execute(select(HostVulnerability).where(HostVulnerability.id == cid))
        v = r.scalar_one_or_none()
        if v:
            return f"[漏洞] CVE: {v.cve_id}\n软件包: {v.package_name}\n当前版本: {v.installed_version}\n修复版本: {v.fixed_version}\nCVSS: {v.cvss_score}\n严重度: {v.severity}\n可利用: {'是' if v.is_exploitable else '否'}"

    elif ctx_type == "process" and cid:
        r = await db.execute(select(SuspiciousProcess).where(SuspiciousProcess.id == cid))
        p = r.scalar_one_or_none()
        if p:
            return f"[可疑进程] 进程名: {p.name}\n路径: {p.exe_path}\n命令行: {p.cmdline}\n用户: {p.user}\n风险等级: {p.risk_level}\n检测规则: {p.detection_rule}\n风险原因: {p.risk_reason}"

    elif ctx_type == "malware" and cid:
        r = await db.execute(select(MalwareScanResult).where(MalwareScanResult.id == cid))
        m = r.scalar_one_or_none()
        if m:
            return f"[恶意软件] 威胁名: {m.threat_name}\n类型: {m.threat_type}\n文件路径: {m.file_path}\n扫描引擎: {m.scan_engine}\n处置: {m.action_taken}"

    elif ctx_type == "overview":
        # 全局安全态势
        r = await db.execute(select(func.count()).select_from(HostAlert).where(HostAlert.status == "open"))
        host_alert_count = r.scalar()
        r = await db.execute(select(func.count()).select_from(Alert).where(Alert.status == "open"))
        net_alert_count = r.scalar()
        r = await db.execute(select(func.count()).select_from(HostVulnerability).where(HostVulnerability.is_exploitable == True))
        exploitable_count = r.scalar()
        r = await db.execute(select(func.count()).select_from(MalwareScanResult))
        malware_count = r.scalar()
        r = await db.execute(select(func.count()).select_from(HostInfo))
        host_count = r.scalar()
        r = await db.execute(select(func.count()).select_from(Device))
        device_count = r.scalar()

        return (
            f"[全局安全态势]\n"
            f"主机告警(未处理): {host_alert_count}\n"
            f"网络告警(未处理): {net_alert_count}\n"
            f"可利用漏洞: {exploitable_count}\n"
            f"恶意软件检出: {malware_count}\n"
            f"监控主机: {host_count}\n"
            f"网络设备: {device_count}\n"
        )

    return None
