# AGENTS.md — 安全专家系统项目规范

## 项目概述
企业网络安全一体化管控与应急响应系统（安全专家系统）
核心能力: 因果推理 · 攻击路径预测 · 自动响应 · 告警降噪 · 主机安全 · AI分析

## 启动命令
```bash
# 后端 (port 8007)
cd /home/cyborg/security-expert-system/backend && source venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8007 --no-server-header

# 前端 (port 5183)
cd /home/cyborg/security-expert-system/frontend && npx vite --port 5183 --host 0.0.0.0

# API文档: http://localhost:8007/docs
```

## 测试账号
- 管理员: admin / admin123

## 技术栈
- Backend: FastAPI + SQLAlchemy (async) + SQLite WAL
- Frontend: Vue 3 + Element Plus + AntV X6 + ECharts
- AI: Ollama (本地) + OpenAI 兼容云端 API
- 知识库: NVD CVE 2.0 + MITRE ATT&CK STIX 2.1
- 安全: JWT + RBAC + 速率限制 + 输入验证 + 路径穿越防护

## 核心模块 (38文件)

### 专家系统引擎 (`app/services/expert/`)
- `causal_reasoning.py` — 因果推理引擎: 贝叶斯网络 + BFS拓扑距离 + 攻击链匹配
- `attack_graph.py` — 攻击图生成器: 拓扑 + CVE + ATT&CK

### 告警降噪 (`app/services/alerts/`)
- `noise_reducer.py` — 去重/关联聚合/动态分级/风暴检测

### 知识库 (`app/services/knowledge/`)
- `syncer.py` — NVD CVE 全量/增量同步 + MITRE ATT&CK 同步
- `storage.py` — 存储后端抽象 (本地/S3/MinIO)
- `auto_sync.py` — 每天凌晨3点自动同步 + 数据导出

### LLM 适配器 (`app/services/llm.py`)
- 统一接口: Ollama + OpenAI 兼容 API
- 支持运行时切换模型

### 主机安全采集 (`app/services/collectors/`)
- `linux_ssh.py` — Linux SSH 远程采集器
- `windows_agent.py` — Windows Agent 接收器

### 安全中间件 (`app/utils/security.py`)
- 速率限制: 登录 10/min, API 120/min, 同步 5/5min
- 输入验证: IP/主机名/设备类型格式校验

### 数据模型 (27表)
- 设备/拓扑/监控指标/告警/安全策略/预案/攻击图/CVE/ATT&CK/审计
- 主机/漏洞/可疑进程/文件完整性/登录事件/恶意软件/主机告警

### API路由 (10模块)
- auth / devices / topology / alerts / policies / playbooks / expert / knowledge / hosts / ai

### 前端页面 (11页面)
- Dashboard / Topology / Alerts / ExpertAnalysis / Devices / Policies
- Playbooks / Hosts / AIModels / Knowledge / Login

## 安全加固 (v1.1)
- JWT SECRET_KEY 自动生成 (不再硬编码)
- 全API速率限制 (登录/API/同步分层)
- 输入验证 (IP格式/主机名/设备类型白名单)
- 告警操作权限检查 (需 admin/operator/analyst)
- 额外安全头 (HSTS/X-Permitted-Cross-Domain/Referrer-Policy)
- 路径穿越防护 (LocalStorage._safe_path)
- 同步端点正确返回 HTTPException (非200+error)

## 知识库自动化
- 每天凌晨3点自动同步 CVE + ATT&CK
- 支持本地/S3/MinIO 三种存储后端
- 同步数据自动导出 JSON 到存储后端
- 同步历史持久化记录
- 环境变量配置:
  ```bash
  KB_STORAGE_BACKEND=local|s3|minio
  KB_LOCAL_PATH=./knowledge_data
  KB_S3_ENDPOINT=https://s3.amazonaws.com
  KB_S3_BUCKET=security-kb
  KB_AUTO_SYNC_ENABLED=true
  KB_AUTO_SYNC_HOUR=3
  ```
