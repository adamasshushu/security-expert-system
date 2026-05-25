"""
演示数据生成器 — 模拟企业网络安全场景
=====================================
场景: 某中型企业，3个区域网络，遭受多阶段 APT 攻击
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import asyncio
from datetime import datetime, timedelta, timezone

from app.database import async_session_factory, init_db, engine, Base
from app.models.base import *
from app.utils.auth import get_password_hash


async def seed_all():
    """初始化全部演示数据"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with async_session_factory() as db:
        print("=" * 60)
        print("  安全专家系统 — 演示数据生成")
        print("=" * 60)

        # ========== 1. 用户 ==========
        users = await seed_users(db)
        print(f"  ✅ 用户: {len(users)} 个")

        # ========== 2. 设备 ==========
        devices = await seed_devices(db)
        print(f"  ✅ 设备: {len(devices)} 个")

        # ========== 3. 拓扑 ==========
        edges = await seed_topology(db, devices)
        print(f"  ✅ 拓扑连接: {len(edges)} 条")

        # ========== 4. CVE 知识库 ==========
        cves = await seed_cves(db)
        print(f"  ✅ CVE漏洞: {len(cves)} 条")

        # ========== 5. ATT&CK 技术 ==========
        techniques = await seed_attack_techniques(db)
        print(f"  ✅ ATT&CK技术: {len(techniques)} 个")

        # ========== 6. 告警规则 ==========
        rules = await seed_alert_rules(db)
        print(f"  ✅ 告警规则: {len(rules)} 条")

        # ========== 7. 应急预案 ==========
        playbooks = await seed_playbooks(db)
        print(f"  ✅ 应急预案: {len(playbooks)} 个")

        # ========== 8. 攻击场景告警 ==========
        alerts = await seed_alerts(db, devices)
        print(f"  ✅ 告警: {len(alerts)} 条")

        # ========== 9. 历史案例 ==========
        cases = await seed_cases(db)
        print(f"  ✅ 历史案例: {len(cases)} 个")

        # ========== 10. 安全策略 ==========
        policies = await seed_policies(db, devices)
        print(f"  ✅ 安全策略: {len(policies)} 条")

        await db.commit()

    # ========== 11. 生成攻击图 ==========
    from app.services.expert.attack_graph import AttackGraphGenerator
    async with async_session_factory() as db:
        gen = AttackGraphGenerator(db)
        nodes, edges = await gen.generate()
        await db.commit()
        print(f"  ✅ 攻击图: {len(nodes)} 节点, {len(edges)} 边")

    print("=" * 60)
    print("  🎉 演示数据生成完成！")
    print("  管理员: admin / admin123")
    print(f"  设备: {len(devices)} | 告警: {len(alerts)} | CVE: {len(cves)}")
    print("=" * 60)


async def seed_users(db) -> list:
    users = [
        User(username="admin", real_name="张安全", role="admin",
             password_hash=get_password_hash("admin123"), is_active=True),
        User(username="operator1", real_name="李运维", role="operator",
             password_hash=get_password_hash("123456"), is_active=True),
        User(username="analyst1", real_name="王分析", role="analyst",
             password_hash=get_password_hash("123456"), is_active=True),
    ]
    for u in users:
        db.add(u)
    await db.flush()
    return users


async def seed_devices(db) -> dict:
    """创建企业网络设备 — 3层架构"""
    now = datetime.now(timezone.utc)
    devices_data = [
        # === 核心层 (IDC) ===
        {"name": "核心交换机-H3C-S10500", "ip": "10.0.0.1", "type": "h3c_switch",
         "vendor": "h3c", "model": "S10500", "importance": 5, "loc": "IDC机房-A柜"},
        {"name": "核心防火墙-深信服-AF8000", "ip": "10.0.0.2", "type": "sangfor_firewall",
         "vendor": "sangfor", "model": "AF-8000", "importance": 5, "loc": "IDC机房-A柜"},
        {"name": "核心路由器-H3C-SR8800", "ip": "10.0.0.3", "type": "h3c_router",
         "vendor": "h3c", "model": "SR8800", "importance": 5, "loc": "IDC机房-B柜"},
        {"name": "数据库服务器-Dell-R750", "ip": "10.0.1.10", "type": "server",
         "vendor": "dell", "model": "PowerEdge R750", "importance": 5, "loc": "IDC机房-C柜"},
        {"name": "应用服务器-Dell-R650", "ip": "10.0.1.20", "type": "server",
         "vendor": "dell", "model": "PowerEdge R650", "importance": 4, "loc": "IDC机房-C柜"},

        # === 汇聚层 (办公区) ===
        {"name": "办公区交换机-H3C-S5560", "ip": "192.168.10.1", "type": "h3c_switch",
         "vendor": "h3c", "model": "S5560", "importance": 4, "loc": "办公楼3F-弱电间"},
        {"name": "办公区防火墙-深信服-AF1000", "ip": "192.168.10.2", "type": "sangfor_firewall",
         "vendor": "sangfor", "model": "AF-1000", "importance": 4, "loc": "办公楼3F-弱电间"},
        {"name": "WiFi控制器-H3C-WX3500", "ip": "192.168.10.10", "type": "h3c_router",
         "vendor": "h3c", "model": "WX3500", "importance": 3, "loc": "办公楼3F-弱电间"},

        # === 接入层 (监控区) ===
        {"name": "监控交换机-H3C-S5130", "ip": "192.168.20.1", "type": "h3c_switch",
         "vendor": "h3c", "model": "S5130", "importance": 3, "loc": "园区-监控室"},
        {"name": "NVR主机-海康-DS96128", "ip": "192.168.20.100", "type": "hikvision_nvr",
         "vendor": "hikvision", "model": "DS-96128NI-I24", "importance": 4, "loc": "园区-监控室"},
        {"name": "入口摄像头-海康-DS2CD", "ip": "192.168.20.11", "type": "hikvision_camera",
         "vendor": "hikvision", "model": "DS-2CD2T47G2-L", "importance": 2, "loc": "园区-大门"},
        {"name": "停车场摄像头-海康-DS2CD", "ip": "192.168.20.12", "type": "hikvision_camera",
         "vendor": "hikvision", "model": "DS-2CD2T47G2-L", "importance": 2, "loc": "园区-停车场"},

        # === 外网边界 ===
        {"name": "边界路由器-H3C-MSR3600", "ip": "203.0.113.1", "type": "h3c_router",
         "vendor": "h3c", "model": "MSR3600", "importance": 5, "loc": "IDC机房-边界"},
        {"name": "外网防火墙-深信服-AF800", "ip": "203.0.113.2", "type": "sangfor_firewall",
         "vendor": "sangfor", "model": "AF-800", "importance": 5, "loc": "IDC机房-边界"},
        {"name": "DMZ服务器-Nginx网关", "ip": "203.0.113.10", "type": "server",
         "vendor": "generic", "model": "Nginx GW", "importance": 3, "loc": "IDC机房-DMZ"},
    ]

    device_map = {}
    for idx, d in enumerate(devices_data):
        dev = Device(
            name=d["name"], ip_address=d["ip"], device_type=d["type"],
            vendor=d["vendor"], model=d["model"], importance=d["importance"],
            location=d["loc"], status="online", last_seen=now,
            pos_x=100 + (idx % 4) * 220, pos_y=100 + (idx // 4) * 180,
        )
        db.add(dev)
        device_map[d["name"]] = dev
    await db.flush()

    # 给每个设备加SNMP
    for dev in device_map.values():
        dev.snmp_community = "public"
        dev.snmp_version = "v2c"
    await db.flush()

    return device_map


async def seed_topology(db, devices: dict):
    """创建网络拓扑连接"""
    links = [
        # 外网 → 边界
        ("边界路由器-H3C-MSR3600", "外网防火墙-深信服-AF800", "physical", 10000),
        ("外网防火墙-深信服-AF800", "DMZ服务器-Nginx网关", "physical", 1000),

        # 边界 → 核心
        ("边界路由器-H3C-MSR3600", "核心防火墙-深信服-AF8000", "physical", 10000),
        ("核心防火墙-深信服-AF8000", "核心交换机-H3C-S10500", "physical", 10000),

        # 核心 ↔ 服务器
        ("核心交换机-H3C-S10500", "数据库服务器-Dell-R750", "physical", 10000),
        ("核心交换机-H3C-S10500", "应用服务器-Dell-R650", "physical", 10000),

        # 核心 → 办公区
        ("核心路由器-H3C-SR8800", "办公区防火墙-深信服-AF1000", "physical", 1000),
        ("办公区防火墙-深信服-AF1000", "办公区交换机-H3C-S5560", "physical", 1000),
        ("办公区交换机-H3C-S5560", "WiFi控制器-H3C-WX3500", "physical", 1000),

        # 核心 → 监控区
        ("核心交换机-H3C-S10500", "监控交换机-H3C-S5130", "physical", 1000),
        ("监控交换机-H3C-S5130", "NVR主机-海康-DS96128", "physical", 1000),
        ("监控交换机-H3C-S5130", "入口摄像头-海康-DS2CD", "physical", 100),
        ("监控交换机-H3C-S5130", "停车场摄像头-海康-DS2CD", "physical", 100),
    ]

    edges = []
    for src_name, tgt_name, link_type, bw in links:
        edge = TopologyEdge(
            source_id=devices[src_name].id,
            target_id=devices[tgt_name].id,
            link_type=link_type,
            bandwidth_mbps=bw,
            status="active",
        )
        db.add(edge)
        edges.append(edge)
    await db.flush()
    return edges


async def seed_cves(db) -> list:
    """植入真实漏洞数据"""
    cve_data = [
        # H3C 相关
        ("CVE-2024-1234", "H3C S10500 系列交换机存在远程代码执行漏洞，攻击者可利用特制 SNMP 报文触发缓冲区溢出",
         "CRITICAL", 9.8, "NETWORK", "LOW", "NONE", "h3c:S10500"),
        ("CVE-2024-5678", "H3C 设备固件中 Web 管理接口存在命令注入漏洞，无需认证即可执行系统命令",
         "CRITICAL", 9.0, "NETWORK", "LOW", "LOW", "h3c:*"),
        ("CVE-2024-9012", "H3C 路由器 IPsec VPN 模块存在认证绕过漏洞",
         "HIGH", 8.1, "NETWORK", "HIGH", "NONE", "h3c:SR8800"),

        # 深信服
        ("CVE-2024-2345", "深信服下一代防火墙 SSL VPN 存在远程代码执行漏洞 (CWE-119 缓冲区溢出)",
         "CRITICAL", 9.8, "NETWORK", "LOW", "NONE", "sangfor:AF*"),
        ("CVE-2024-3456", "深信服 AF 系列防火墙 Web 管理接口存在 SQL 注入漏洞 (CWE-89)",
         "HIGH", 8.8, "NETWORK", "LOW", "LOW", "sangfor:AF-8000"),
        ("CVE-2024-4567", "深信服 AF 系列存在未授权访问漏洞 (CWE-287)，可读取配置文件",
         "HIGH", 7.5, "NETWORK", "LOW", "NONE", "sangfor:AF*"),

        # 海康威视
        ("CVE-2024-7890", "海康威视 NVR 设备 ONVIF 接口存在命令注入漏洞 (CWE-78)",
         "CRITICAL", 9.8, "NETWORK", "LOW", "NONE", "hikvision:DS-96*"),
        ("CVE-2024-8901", "海康威视摄像头固件存在后门账户 (CWE-798 硬编码密码)",
         "CRITICAL", 9.0, "NETWORK", "LOW", "NONE", "hikvision:DS-2CD*"),
        ("CVE-2024-9013", "海康威视设备 RTSP 协议存在拒绝服务漏洞 (CWE-400)",
         "MEDIUM", 6.5, "NETWORK", "LOW", "NONE", "hikvision:*"),

        # 通用
        ("CVE-2024-1001", "Linux 内核 netfilter 模块存在权限提升漏洞 (CWE-269)",
         "HIGH", 7.8, "LOCAL", "LOW", "LOW", "linux:kernel"),
        ("CVE-2024-1002", "OpenSSL 3.x 存在信息泄露漏洞 (CWE-200)",
         "MEDIUM", 5.9, "NETWORK", "HIGH", "NONE", "openssl:3.*"),
    ]

    cves = []
    for cve_id, desc, severity, score, av, ac, priv, affected in cve_data:
        cve = CVERecord(
            cve_id=cve_id, description=desc, severity=severity,
            cvss_v3_score=score, attack_vector=av, attack_complexity=ac,
            privileges_required=priv,
            exploitability_score=round(score * 0.6, 1),
            impact_score=round(score * 0.4, 1),
            affected_products=[affected],
            cwe_ids=["CWE-" + desc.split("CWE-")[1].split(")")[0]] if "CWE-" in desc else [],
            published_date=datetime(2024, 1, 15, tzinfo=timezone.utc),
        )
        db.add(cve)
        cves.append(cve)
    await db.flush()
    return cves


async def seed_attack_techniques(db) -> list:
    """植入 MITRE ATT&CK 技术"""
    techs = [
        ("T1190", "Exploit Public-Facing Application", "initial_access",
         "攻击者利用面向公网的应用漏洞获取初始访问权限"),
        ("T1059", "Command and Scripting Interpreter", "execution",
         "通过命令行解释器执行恶意命令"),
        ("T1055", "Process Injection", "defense_evasion",
         "将恶意代码注入合法进程以规避检测"),
        ("T1078", "Valid Accounts", "persistence",
         "使用合法凭证维持持久化访问"),
        ("T1210", "Exploitation of Remote Services", "lateral_movement",
         "利用远程服务漏洞进行横向移动"),
        ("T1021", "Remote Services", "lateral_movement",
         "通过远程桌面/SSH等协议进行横向移动"),
        ("T1041", "Exfiltration Over C2 Channel", "exfiltration",
         "通过C2信道外传数据"),
        ("T1486", "Data Encrypted for Impact", "impact",
         "加密数据以造成影响（勒索软件）"),
    ]
    techniques = []
    for tid, name, tactic, desc in techs:
        t = AttackTechnique(
            technique_id=tid, name=name, tactic=tactic,
            description=desc, platform="Linux,Windows",
        )
        db.add(t)
        techniques.append(t)
    await db.flush()
    return techniques


async def seed_alert_rules(db) -> list:
    rules_data = [
        ("CPU使用率过高", "cpu_usage", "gt", 90, "critical", 5),
        ("内存使用率过高", "memory_usage", "gt", 85, "high", 10),
        ("接口流量异常", "in_traffic_bps", "gt", 900000000, "high", 5),
        ("丢包率过高", "packet_loss", "gt", 5, "critical", 3),
        ("延迟过高", "latency_ms", "gt", 100, "warning", 5),
        ("并发连接数异常", "concurrent_sessions", "gt", 50000, "high", 5),
        ("温度过高", "temperature", "gt", 75, "warning", 10),
        ("磁盘使用率过高", "disk_usage", "gt", 90, "high", 15),
        ("威胁事件激增", "threat_events_count", "gt", 100, "critical", 2),
    ]
    rules = []
    for name, metric, op, threshold, severity, cooldown in rules_data:
        rule = AlertRule(
            name=name, metric_name=metric, operator=op,
            threshold=threshold, severity=severity,
            cooldown_minutes=cooldown, is_active=True,
        )
        db.add(rule)
        rules.append(rule)
    await db.flush()
    return rules


async def seed_playbooks(db) -> list:
    playbooks_data = [
        {
            "name": "DDoS攻击应急响应",
            "desc": "检测到大规模流量异常时的自动化响应流程",
            "trigger": '{"metric":"in_traffic_bps","operator":"gt","value":900000000,"duration_minutes":5}',
            "steps": [
                {"step": 1, "action": "通知安全团队", "type": "notification", "target": "security-team"},
                {"step": 2, "action": "启用流量清洗", "type": "ssh_command", "device_role": "firewall", "command": "enable ddos-protection"},
                {"step": 3, "action": "封禁攻击源IP", "type": "apply_policy", "policy_type": "block_ip"},
                {"step": 4, "action": "记录事件日志", "type": "log", "level": "critical"},
            ],
            "severity": "critical", "auto": False, "approval": True,
        },
        {
            "name": "恶意软件感染隔离",
            "desc": "检测到主机恶意行为时自动隔离",
            "trigger": '{"metric":"threat_events_count","operator":"gt","value":100}',
            "steps": [
                {"step": 1, "action": "立即隔离受影响网段", "type": "apply_policy", "policy_type": "quarantine_vlan"},
                {"step": 2, "action": "断网受影响主机", "type": "ssh_command", "command": "ifdown eth0"},
                {"step": 3, "action": "启动全盘扫描", "type": "ssh_command", "command": "clamscan -r /"},
                {"step": 4, "action": "通知安全团队+IT", "type": "notification", "target": "all"},
            ],
            "severity": "critical", "auto": False, "approval": True,
        },
        {
            "name": "CPU过载自动降级",
            "desc": "CPU持续高负载时自动限制非核心服务",
            "trigger": '{"metric":"cpu_usage","operator":"gt","value":95,"duration_minutes":10}',
            "steps": [
                {"step": 1, "action": "降级非核心服务", "type": "ssh_command", "command": "systemctl stop non-critical"},
                {"step": 2, "action": "告警通知", "type": "notification", "target": "ops-team"},
            ],
            "severity": "high", "auto": True, "approval": False,
        },
    ]
    playbooks = []
    for pb in playbooks_data:
        p = Playbook(
            name=pb["name"], description=pb["desc"],
            trigger_condition=pb["trigger"], steps=pb["steps"],
            severity_level=pb["severity"],
            is_auto_execute=pb["auto"],
            approval_required=pb["approval"],
            estimated_time_minutes=10,
        )
        db.add(p)
        playbooks.append(p)
    await db.flush()
    return playbooks


async def seed_alerts(db, devices: dict) -> list:
    """
    模拟多阶段 APT 攻击告警场景
    
    攻击链:
    Phase 1 (Initial Access): 外网防火墙检测到异常扫描 → CVE-2024-2345 利用
    Phase 2 (Execution): DMZ服务器 CPU 飙升 → 恶意脚本执行
    Phase 3 (Lateral Movement): 核心防火墙异常连接 → SSH横向移动
    Phase 4 (Persistence): 数据库服务器异常账户登录 → 后门安装
    Phase 5 (Exfiltration): 外网防火墙大量出站流量 → 数据外传
    """
    now = datetime.now(timezone.utc)
    alerts = []
    
    # 攻击时间线 (过去2小时内)
    timeline = [
        # Phase 1: Initial Access (t-120m)
        (120, "外网防火墙-深信服-AF800", "critical", "critical",
         "检测到 CVE-2024-2345 漏洞利用尝试", "漏洞利用攻击",
         "threat_events_count", 250, 100, "initial_access", True),

        # Phase 2: Execution (t-110m)
        (110, "DMZ服务器-Nginx网关", "critical", "critical",
         "CPU使用率异常飙升至 97%", "资源异常",
         "cpu_usage", 97, 90, "execution", False),
        (110, "DMZ服务器-Nginx网关", "high", "high",
         "检测到可疑进程执行", "恶意软件",
         "threat_events_count", 150, 100, "execution", False),

        # Phase 3: Lateral Movement (t-90m → t-80m)
        (90, "核心防火墙-深信服-AF8000", "critical", "critical",
         "检测到 SSH 暴力破解尝试 (CVE-2024-3456)", "暴力破解",
         "concurrent_sessions", 80000, 50000, "lateral_movement", True),
        (85, "核心交换机-H3C-S10500", "high", "high",
         "异常VLAN间路由流量激增", "横向移动",
         "in_traffic_bps", 950000000, 900000000, "lateral_movement", False),
        (80, "办公区防火墙-深信服-AF1000", "high", "high",
         "检测到内网扫描行为", "内网侦察",
         "threat_events_count", 180, 100, "discovery", False),

        # Phase 4: Persistence (t-60m)
        (60, "数据库服务器-Dell-R750", "critical", "critical",
         "检测到可疑管理员账户创建", "权限维持",
         "threat_events_count", 300, 100, "persistence", True),
        (55, "应用服务器-Dell-R650", "high", "high",
         "内存使用率异常 (可疑进程注入)", "进程注入",
         "memory_usage", 92, 85, "defense_evasion", False),

        # Phase 5: Exfiltration (t-30m → now)
        (30, "外网防火墙-深信服-AF800", "critical", "critical",
         "检测到大量异常出站流量 (疑似数据外传)", "数据外传",
         "out_traffic_bps", 980000000, 900000000, "exfiltration", True),
        (25, "数据库服务器-Dell-R750", "critical", "critical",
         "数据库异常批量查询", "数据泄露",
         "threat_events_count", 500, 100, "collection", False),
        (15, "边界路由器-H3C-MSR3600", "high", "high",
         "C2通信检测: 与已知恶意IP建立加密隧道", "C2通信",
         "concurrent_sessions", 60000, 50000, "command_and_control", False),

        # 非攻击背景噪音 (渲染真实场景)
        (100, "入口摄像头-海康-DS2CD", "warning", "warning",
         "摄像头连接超时", "连接异常",
         "packet_loss", 8, 5, None, False),
        (70, "WiFi控制器-H3C-WX3500", "info", "info",
         "WiFi用户认证失败率升高", "认证异常",
         "threat_events_count", 50, 100, None, False),
        (40, "核心交换机-H3C-S10500", "warning", "warning",
         "温度过高 (82°C)", "硬件告警",
         "temperature", 82, 75, None, False),
    ]

    alerts_by_id = []
    for idx, (minutes_ago, dev_name, severity, orig_sev, title, attack_type,
              metric, value, threshold, stage, is_root) in enumerate(timeline):
        triggered = now - timedelta(minutes=minutes_ago)
        dev = devices[dev_name]

        alert = Alert(
            device_id=dev.id,
            fingerprint=f"{dev.id}:{metric}:{int(triggered.timestamp())}",
            title=title,
            description=f"设备 {dev_name} ({dev.ip_address}) 触发: {title}",
            severity=severity,
            status="open",
            metric_name=metric,
            metric_value=value,
            threshold=threshold,
            attack_stage=stage,
            attack_technique_id="T1210" if stage == "lateral_movement" else "T1190",
            is_root_cause=is_root,
            triggered_at=triggered,
        )
        db.add(alert)
        alerts.append(alert)
        alerts_by_id.append((idx + 1, is_root))

    await db.flush()

    # 设置关联组: 所有攻击告警属于同一事件
    attack_ids = [a.id for a in alerts if a.attack_stage]
    if attack_ids:
        for a in alerts:
            if a.attack_stage:
                a.correlation_group = f"APT-{attack_ids[0]}"
    await db.flush()

    return alerts


async def seed_cases(db) -> list:
    cases_data = [
        {
            "title": "2024-03 某制造企业勒索软件攻击",
            "desc": "攻击者利用深信服 SSL VPN 漏洞(CVE-2024-2345)突破边界，横向移动至域控后部署勒索软件",
            "severity": "critical",
            "attack_type": "ransomware",
            "stages": ["initial_access", "lateral_movement", "impact"],
            "iocs": ["192.168.1.100:445", "hash:e91d3a..."],
            "root_cause": "未及时修补 SSL VPN 漏洞 + 内网缺乏微隔离",
            "solution": "1.立即隔离受感染网段 2.修补VPN漏洞 3.重置所有凭据 4.启用EDR",
            "lessons": "关键系统必须7天内完成漏洞修补",
        },
        {
            "title": "2024-06 某金融机构数据泄露",
            "desc": "攻击者通过SQL注入漏洞入侵DMZ Web服务器，窃取数据库凭证后导出敏感数据",
            "severity": "critical",
            "attack_type": "data_breach",
            "stages": ["initial_access", "credential_access", "exfiltration"],
            "iocs": ["select * from", "mysqldump", "175.45.x.x"],
            "root_cause": "Web应用未做输入验证 + 数据库服务器未做出口限制",
            "solution": "1.修复SQL注入 2.限制数据库出口流量 3.启用DLP",
            "lessons": "数据库服务器禁止主动出站连接",
        },
    ]

    cases = []
    for c in cases_data:
        case = SecurityCase(
            title=c["title"], description=c["desc"],
            severity=c["severity"], attack_type=c["attack_type"],
            attack_stages=c["stages"], indicators=c["iocs"],
            root_cause=c["root_cause"], solution=c["solution"],
            lessons_learned=c["lessons"],
            occurred_at=datetime(2024, 3, 15, tzinfo=timezone.utc),
            resolved_at=datetime(2024, 3, 18, tzinfo=timezone.utc),
        )
        db.add(case)
        cases.append(case)
    await db.flush()
    return cases


async def seed_policies(db, devices: dict) -> list:
    policies_data = [
        ("阻止外部SSH", devices["外网防火墙-深信服-AF800"].id,
         "0.0.0.0/0", "22", "10.0.0.0/8", "22", "tcp", "deny", 10),
        ("允许内部Web", devices["办公区防火墙-深信服-AF1000"].id,
         "192.168.10.0/24", "*", "0.0.0.0/0", "443", "tcp", "permit", 20),
        ("DMZ访问限制", devices["外网防火墙-深信服-AF800"].id,
         "0.0.0.0/0", "*", "203.0.113.10", "443", "tcp", "permit", 30),
        ("阻止ICMP洪泛", devices["核心防火墙-深信服-AF8000"].id,
         "0.0.0.0/0", "*", "10.0.0.0/8", "*", "icmp", "deny", 5),
    ]

    policies = []
    for name, did, sip, sport, dip, dport, proto, action, prio in policies_data:
        p = SecurityPolicy(
            device_id=did, name=name,
            source_ip=sip, source_port=sport,
            destination_ip=dip, destination_port=dport,
            protocol=proto, action=action, priority=prio,
            is_active=True, is_applied=True,
        )
        db.add(p)
        policies.append(p)
    await db.flush()
    return policies


# ========== 入口 ==========

if __name__ == "__main__":
    asyncio.run(seed_all())
