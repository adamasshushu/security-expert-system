"""
安全专家系统 — 数据库模型 (20+ 表)
================================
覆盖: 设备/拓扑/监控/告警/策略/预案/知识库/审计/用户
"""
from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime, Text,
    ForeignKey, JSON, Enum as SAEnum, BigInteger, UniqueConstraint
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.database import Base


# ============================================================
# 1. 用户与权限
# ============================================================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    real_name = Column(String(100))
    email = Column(String(128))
    phone = Column(String(20))
    password_hash = Column(String(256), nullable=False)
    role = Column(String(20), nullable=False, default="viewer", comment="admin/operator/analyst/viewer")
    department = Column(String(100))
    is_active = Column(Boolean, default=True)
    last_login = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


# ============================================================
# 2. 设备管理
# ============================================================

class Device(Base):
    """网元设备 — H3C/深信服/海康"""
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(17))
    device_type = Column(String(32), nullable=False, index=True, comment="h3c_switch/h3c_firewall/h3c_router/sangfor_firewall/hikvision_camera/hikvision_nvr/server")
    vendor = Column(String(32), comment="h3c/sangfor/hikvision/generic")
    model = Column(String(64))
    firmware_version = Column(String(32))
    serial_number = Column(String(64))

    # SNMP 认证
    snmp_version = Column(String(4), comment="v2c/v3")
    snmp_community = Column(String(64))
    snmp_port = Column(Integer, default=161)
    snmpv3_user = Column(String(64))
    snmpv3_auth_proto = Column(String(8))
    snmpv3_auth_key = Column(String(128))
    snmpv3_priv_proto = Column(String(8))
    snmpv3_priv_key = Column(String(128))

    # SSH
    ssh_port = Column(Integer, default=22)
    ssh_username = Column(String(64))
    ssh_password = Column(String(256))
    ssh_key_file = Column(String(256))

    # 海康 ONVIF
    onvif_port = Column(Integer, default=80)
    onvif_username = Column(String(64))
    onvif_password = Column(String(256))
    rtsp_url = Column(String(256))

    # 状态
    status = Column(String(16), default="unknown", comment="online/offline/degraded/unknown")
    last_seen = Column(DateTime(timezone=True))
    location = Column(String(128))
    rack_position = Column(String(32))
    importance = Column(Integer, default=1, comment="1-5 重要度")

    # 拓扑位置
    pos_x = Column(Float)
    pos_y = Column(Float)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    # 关系
    monitoring_data = relationship("DeviceMetric", back_populates="device", lazy="selectin")
    alerts = relationship("Alert", back_populates="device", lazy="selectin")
    interfaces = relationship("DeviceInterface", back_populates="device", lazy="selectin")


class DeviceInterface(Base):
    """设备端口"""
    __tablename__ = "device_interfaces"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(64), nullable=False)
    if_index = Column(Integer)
    if_type = Column(String(32))
    mac_address = Column(String(17))
    ip_address = Column(String(45))
    speed_mbps = Column(Integer)
    status = Column(String(16), default="unknown", comment="up/down/unknown")
    in_traffic_bps = Column(Float)
    out_traffic_bps = Column(Float)
    in_errors = Column(Integer, default=0)
    out_errors = Column(Integer, default=0)
    vlan_id = Column(Integer)

    device = relationship("Device", back_populates="interfaces", lazy="selectin")


class TopologyEdge(Base):
    """拓扑连接"""
    __tablename__ = "topology_edges"
    __table_args__ = (UniqueConstraint("source_id", "target_id"),)

    id = Column(Integer, primary_key=True, index=True)
    source_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    source_port = Column(String(64))
    target_port = Column(String(64))
    link_type = Column(String(32), comment="physical/virtual/wireless")
    bandwidth_mbps = Column(Integer)
    status = Column(String(16), default="active")

    source = relationship("Device", foreign_keys=[source_id], lazy="selectin")
    target = relationship("Device", foreign_keys=[target_id], lazy="selectin")


# ============================================================
# 3. 监控指标 (时序)
# ============================================================

class DeviceMetric(Base):
    """
    设备性能指标 — 500设备 × 12指标/5分钟 = 144万/天
    建议: 生产环境用 TimescaleDB hypertable 或 InfluxDB
    """
    __tablename__ = "device_metrics"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    collected_at = Column(DateTime(timezone=True), nullable=False, index=True)

    cpu_usage = Column(Float, comment="CPU 使用率 %")
    memory_usage = Column(Float, comment="内存使用率 %")
    disk_usage = Column(Float, comment="磁盘使用率 %")
    temperature = Column(Float, comment="温度 °C")

    # 网络指标
    in_traffic_bps = Column(Float)
    out_traffic_bps = Column(Float)
    total_connections = Column(Integer)
    packet_loss = Column(Float, comment="丢包率 %")
    latency_ms = Column(Float, comment="延迟 ms")

    # 安全指标
    concurrent_sessions = Column(Integer, comment="并发会话数")
    threat_events_count = Column(Integer)

    device = relationship("Device", back_populates="monitoring_data", lazy="selectin")


# ============================================================
# 4. 告警系统
# ============================================================

class AlertRule(Base):
    """告警规则"""
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text)
    metric_name = Column(String(64), nullable=False)
    operator = Column(String(8), nullable=False, comment="gt/lt/eq/ne")
    threshold = Column(Float, nullable=False)
    severity = Column(String(16), default="warning", comment="critical/high/warning/info")
    cooldown_minutes = Column(Integer, default=5)
    is_active = Column(Boolean, default=True)
    device_type_filter = Column(String(64), comment="null=all, or specific type")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Alert(Base):
    """告警事件 — 支持关联聚合 + 根因标记"""
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    rule_id = Column(Integer, ForeignKey("alert_rules.id", ondelete="SET NULL"))
    fingerprint = Column(String(64), index=True, comment="去重指纹 = hash(device+metric+time_window)")

    title = Column(String(256), nullable=False)
    description = Column(Text)
    severity = Column(String(16), nullable=False, comment="critical/high/warning/info")
    status = Column(String(16), default="open", index=True, comment="open/acknowledged/resolved/suppressed")

    metric_name = Column(String(64))
    metric_value = Column(Float)
    threshold = Column(Float)

    # 关联与降噪
    correlation_group = Column(String(64), index=True, comment="关联组ID，同根因告警聚合")
    root_cause_id = Column(BigInteger, ForeignKey("alerts.id"), comment="根因告警ID")
    is_root_cause = Column(Boolean, default=False)
    correlation_score = Column(Float, comment="关联置信度 0-1")

    # 攻击上下文
    attack_stage = Column(String(32), comment="MITRE ATT&CK tactic: initial_access/execution/persistence/...")
    attack_technique_id = Column(String(16), comment="T1234.001")

    triggered_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    acknowledged_at = Column(DateTime(timezone=True))
    acknowledged_by = Column(Integer, ForeignKey("users.id"))
    resolved_at = Column(DateTime(timezone=True))
    resolved_by = Column(Integer, ForeignKey("users.id"))

    device = relationship("Device", back_populates="alerts", lazy="selectin")


# ============================================================
# 5. 安全策略
# ============================================================

class SecurityPolicy(Base):
    """安全策略 — ACL规则/防火墙策略"""
    __tablename__ = "security_policies"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text)

    # 五元组
    source_ip = Column(String(45))
    source_port = Column(String(16))
    destination_ip = Column(String(45))
    destination_port = Column(String(16))
    protocol = Column(String(8), comment="tcp/udp/icmp/any")

    action = Column(String(16), nullable=False, comment="permit/deny")
    priority = Column(Integer, default=0)
    is_active = Column(Boolean, default=True)
    is_applied = Column(Boolean, default=False)

    # 审计
    created_by = Column(Integer, ForeignKey("users.id"))
    approved_by = Column(Integer, ForeignKey("users.id"))
    applied_at = Column(DateTime(timezone=True))
    expires_at = Column(DateTime(timezone=True))

    created_at = Column(DateTime(timezone=True), server_default=func.now())


class PolicyChangeLog(Base):
    """策略变更审计"""
    __tablename__ = "policy_change_logs"

    id = Column(Integer, primary_key=True, index=True)
    policy_id = Column(Integer, ForeignKey("security_policies.id", ondelete="CASCADE"), index=True)
    change_type = Column(String(16), comment="create/update/delete/apply/rollback")
    old_value = Column(JSON)
    new_value = Column(JSON)
    changed_by = Column(Integer, ForeignKey("users.id"))
    changed_at = Column(DateTime(timezone=True), server_default=func.now())


class PolicyConflictCheck(Base):
    """策略冲突检测结果"""
    __tablename__ = "policy_conflict_checks"

    id = Column(Integer, primary_key=True, index=True)
    policy_a_id = Column(Integer, ForeignKey("security_policies.id", ondelete="CASCADE"))
    policy_b_id = Column(Integer, ForeignKey("security_policies.id", ondelete="CASCADE"))
    conflict_type = Column(String(32), comment="shadow/redundant/generalization/correlation/opposite")
    description = Column(Text)
    severity = Column(String(16), default="warning")
    checked_at = Column(DateTime(timezone=True), server_default=func.now())


# ============================================================
# 6. 应急预案
# ============================================================

class Playbook(Base):
    """应急预案/响应剧本"""
    __tablename__ = "playbooks"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text)
    trigger_condition = Column(Text, comment="触发条件 JSON")
    steps = Column(JSON, nullable=False, comment="预案步骤列表")
    severity_level = Column(String(16), comment="critical/high/medium/low")
    is_auto_execute = Column(Boolean, default=False)
    approval_required = Column(Boolean, default=True)
    estimated_time_minutes = Column(Integer)
    created_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class PlaybookExecution(Base):
    """预案执行记录"""
    __tablename__ = "playbook_executions"

    id = Column(Integer, primary_key=True, index=True)
    playbook_id = Column(Integer, ForeignKey("playbooks.id"), nullable=False)
    triggered_by_alert_id = Column(BigInteger, ForeignKey("alerts.id"))
    status = Column(String(16), default="pending", comment="pending/approved/running/completed/failed/rollback")
    steps_executed = Column(JSON, comment="各步骤执行结果")
    result_summary = Column(Text)
    executed_by = Column(Integer, ForeignKey("users.id"))
    approved_by = Column(Integer, ForeignKey("users.id"))
    started_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


# ============================================================
# 7. 攻击图 (Attack Graph)
# ============================================================

class AttackGraphNode(Base):
    """攻击图节点 — 设备/漏洞/攻击技术"""
    __tablename__ = "attack_graph_nodes"

    id = Column(Integer, primary_key=True, index=True)
    graph_version = Column(String(32), index=True, comment="攻击图版本号")
    node_type = Column(String(32), comment="device/vulnerability/attacker/target/pivot")
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"))
    cve_id = Column(String(16), index=True, comment="CVE-2024-xxxx")
    attack_technique_id = Column(String(16), comment="T1234.001")
    label = Column(String(256))
    risk_score = Column(Float, comment="节点风险值 0-100")
    exploitability_score = Column(Float, comment="可利用性评分")
    impact_score = Column(Float, comment="影响评分")
    compromised = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AttackGraphEdge(Base):
    """攻击图边 — 攻击路径"""
    __tablename__ = "attack_graph_edges"

    id = Column(Integer, primary_key=True, index=True)
    graph_version = Column(String(32), index=True)
    source_id = Column(Integer, ForeignKey("attack_graph_nodes.id", ondelete="CASCADE"))
    target_id = Column(Integer, ForeignKey("attack_graph_nodes.id", ondelete="CASCADE"))
    edge_type = Column(String(32), comment="exploit/connect/pivot/escalate")
    probability = Column(Float, comment="攻击成功概率 0-1")
    precondition = Column(Text, comment="前置条件")
    attack_vector = Column(String(128))

    source = relationship("AttackGraphNode", foreign_keys=[source_id], lazy="selectin")
    target = relationship("AttackGraphNode", foreign_keys=[target_id], lazy="selectin")


# ============================================================
# 8. 知识库
# ============================================================

class CVERecord(Base):
    """CVE 漏洞库"""
    __tablename__ = "cve_records"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(16), unique=True, nullable=False, index=True)
    description = Column(Text)
    severity = Column(String(16), comment="NONE/LOW/MEDIUM/HIGH/CRITICAL")
    cvss_v3_score = Column(Float)
    cvss_v3_vector = Column(String(128))
    attack_vector = Column(String(32))
    attack_complexity = Column(String(16))
    privileges_required = Column(String(16))
    user_interaction = Column(String(16))
    scope = Column(String(16))
    exploitability_score = Column(Float)
    impact_score = Column(Float)

    affected_products = Column(JSON, comment="受影响产品列表")
    cwe_ids = Column(JSON, comment="关联CWE列表")
    references = Column(JSON, comment="参考链接")
    published_date = Column(DateTime(timezone=True))
    last_modified = Column(DateTime(timezone=True))

    synced_at = Column(DateTime(timezone=True), server_default=func.now())


class AttackTechnique(Base):
    """MITRE ATT&CK 攻击技术"""
    __tablename__ = "attack_techniques"

    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String(16), unique=True, nullable=False, index=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    tactic = Column(String(64), comment="initial_access/execution/...")
    platform = Column(String(64))
    data_sources = Column(JSON)
    detection = Column(Text)
    mitigation = Column(Text)
    related_cves = Column(JSON)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SecurityCase(Base):
    """历史安全案例"""
    __tablename__ = "security_cases"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(256), nullable=False)
    description = Column(Text)
    severity = Column(String(16))
    attack_type = Column(String(64), comment="ddos/phishing/ransomware/apt/...")
    attack_stages = Column(JSON, comment="攻击阶段序列")
    affected_devices = Column(JSON)
    indicators = Column(JSON, comment="IOC 指标")
    root_cause = Column(Text)
    solution = Column(Text)
    lessons_learned = Column(Text)
    occurred_at = Column(DateTime(timezone=True))
    resolved_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


# ============================================================
# 9. 审计日志
# ============================================================

class AuditLog(Base):
    """操作审计日志"""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action = Column(String(32), nullable=False, comment="login/logout/create/update/delete/execute")
    resource_type = Column(String(32), comment="device/policy/playbook/user/alert")
    resource_id = Column(Integer)
    detail = Column(JSON, comment="操作详情")
    ip_address = Column(String(45))
    user_agent = Column(String(256))
    status = Column(String(16), default="success")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)


# ============================================================
# 10. 系统配置
# ============================================================

class SystemConfig(Base):
    """系统配置"""
    __tablename__ = "system_config"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(64), unique=True, nullable=False, index=True)
    value = Column(Text)
    description = Column(String(256))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


# ============================================================
# 11. 主机安全 (HIDS/EDR)
# ============================================================

class HostInfo(Base):
    """受监控主机"""
    __tablename__ = "hosts"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(128), nullable=False)
    ip_address = Column(String(45))
    os_type = Column(String(16), nullable=False, comment="linux/windows")
    os_version = Column(String(64))
    kernel_version = Column(String(64))
    arch = Column(String(16))
    cpu_cores = Column(Integer)
    memory_mb = Column(Integer)
    disk_gb = Column(Integer)

    # Agent 信息
    agent_version = Column(String(16))
    agent_last_seen = Column(DateTime(timezone=True))

    # SSH 连接 (Linux)
    ssh_host = Column(String(128))
    ssh_port = Column(Integer, default=22)
    ssh_user = Column(String(64))
    ssh_key_file = Column(String(256))

    # WinRM 连接 (Windows)
    winrm_port = Column(Integer, default=5985)
    winrm_user = Column(String(64))
    winrm_password = Column(String(256))

    status = Column(String(16), default="unknown")
    importance = Column(Integer, default=2)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class HostVulnerability(Base):
    """主机漏洞扫描结果"""
    __tablename__ = "host_vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    cve_id = Column(String(16), index=True)
    package_name = Column(String(128), comment="受影响软件包名")
    installed_version = Column(String(64))
    fixed_version = Column(String(64))
    severity = Column(String(16))
    cvss_score = Column(Float)
    description = Column(Text)
    is_exploitable = Column(Boolean, default=False)
    remediation = Column(Text)
    detected_at = Column(DateTime(timezone=True), server_default=func.now())


class SuspiciousProcess(Base):
    """可疑进程检测"""
    __tablename__ = "suspicious_processes"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    pid = Column(Integer)
    ppid = Column(Integer)
    name = Column(String(128))
    exe_path = Column(String(512))
    cmdline = Column(Text)
    user = Column(String(64))
    cpu_percent = Column(Float)
    memory_mb = Column(Float)

    # 检测信息
    detection_rule = Column(String(128), comment="匹配的检测规则名")
    risk_level = Column(String(16), comment="critical/high/medium/low")
    risk_reason = Column(Text, comment="判定理由")
    signature_status = Column(String(32), comment="signed/unsigned/invalid")

    # 网络
    listening_ports = Column(JSON)
    outbound_connections = Column(JSON)

    detected_at = Column(DateTime(timezone=True), server_default=func.now())
    resolved = Column(Boolean, default=False)
    resolved_at = Column(DateTime(timezone=True))


class FileIntegrityEvent(Base):
    """文件完整性变化"""
    __tablename__ = "file_integrity_events"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    file_path = Column(String(512), nullable=False)
    event_type = Column(String(16), comment="created/modified/deleted/permission_change")
    old_hash = Column(String(64))
    new_hash = Column(String(64))
    old_permissions = Column(String(16))
    new_permissions = Column(String(16))
    file_size = Column(Integer)
    process_name = Column(String(128))
    is_suspicious = Column(Boolean, default=False)
    detected_at = Column(DateTime(timezone=True), server_default=func.now())


class HostLoginEvent(Base):
    """登录事件（暴力破解/异常登录检测）"""
    __tablename__ = "host_login_events"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    username = Column(String(64))
    source_ip = Column(String(45))
    event_type = Column(String(16), comment="success/failure/bruteforce")
    auth_method = Column(String(32), comment="password/key/kerberos")
    service = Column(String(32), comment="ssh/rdp/console")
    failure_count = Column(Integer, default=0)
    is_suspicious = Column(Boolean, default=False)
    suspicion_reason = Column(Text)
    detected_at = Column(DateTime(timezone=True), server_default=func.now())


class MalwareScanResult(Base):
    """病毒/木马扫描结果"""
    __tablename__ = "malware_scans"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_engine = Column(String(32), comment="clamav/defender/custom")
    file_path = Column(String(512))
    threat_name = Column(String(256))
    threat_type = Column(String(32), comment="virus/trojan/rootkit/adware/ransomware")
    action_taken = Column(String(16), comment="quarantined/deleted/ignored")
    detected_at = Column(DateTime(timezone=True), server_default=func.now())


class HostAlert(Base):
    """主机安全告警（统一汇聚）"""
    __tablename__ = "host_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_type = Column(String(32), comment="vulnerability/malware/process/login/file_integrity/attack")
    title = Column(String(256), nullable=False)
    description = Column(Text)
    severity = Column(String(16), nullable=False)
    status = Column(String(16), default="open")
    source_ref_id = Column(Integer, comment="关联源记录ID（如 suspicious_processes.id）")
    source_table = Column(String(32))
    triggered_at = Column(DateTime(timezone=True), server_default=func.now())
    resolved_at = Column(DateTime(timezone=True))
