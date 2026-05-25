<template>
  <div class="hosts-page">
    <h1 class="page-title">💻 主机安全监控</h1>

    <!-- 统计卡片 -->
    <div class="stats-grid">
      <div class="stat-card info">
        <div class="stat-value">{{ hosts.length }}</div>
        <div class="stat-label">受控主机</div>
      </div>
      <div class="stat-card online">
        <div class="stat-value">{{ hosts.filter(h => h.status === 'online').length }}</div>
        <div class="stat-label">在线</div>
      </div>
      <div class="stat-card critical">
        <div class="stat-value">{{ hostAlertCount }}</div>
        <div class="stat-label">主机告警</div>
      </div>
      <div class="stat-card high">
        <div class="stat-value">{{ vulnCount }}</div>
        <div class="stat-label">未修复漏洞</div>
      </div>
    </div>

    <!-- 主内容区 -->
    <div class="hosts-layout">
      <!-- 主机列表 -->
      <div class="host-list-panel">
        <div class="panel-header">
          <h3>📋 主机列表</h3>
          <el-button type="primary" size="small" @click="addHostVisible = true">+ 添加</el-button>
        </div>
        <div class="host-list">
          <div
            v-for="host in hosts"
            :key="host.id"
            class="host-item"
            :class="{ active: selectedHost?.id === host.id }"
            @click="selectHost(host)"
          >
            <div class="host-item-top">
              <span class="host-icon">{{ host.os_type === 'windows' ? '🪟' : '🐧' }}</span>
              <div class="host-item-info">
                <div class="host-name">{{ host.hostname }}</div>
                <div class="host-ip">{{ host.ip_address }}</div>
              </div>
              <span class="host-status" :class="host.status">
                {{ host.status === 'online' ? '在线' : host.status === 'offline' ? '离线' : '未知' }}
              </span>
            </div>
            <div class="host-item-meta">
              <span>{{ host.os_type }}{{ host.os_version ? ' ' + host.os_version : '' }}</span>
              <span v-if="host.importance >= 3" class="tag-critical">核心</span>
            </div>
          </div>
          <div v-if="!hosts.length" class="empty-hint">暂无主机，请添加监控节点</div>
        </div>
      </div>

      <!-- 详情区 -->
      <div class="host-detail-panel">
        <div v-if="!selectedHost" class="empty-state">
          <div class="empty-icon">🖥️</div>
          <p>选择一台主机查看详情</p>
        </div>

        <template v-else>
          <div class="detail-header">
            <h2>{{ selectedHost.hostname }}</h2>
            <div class="detail-meta">
              <el-tag size="small" :type="selectedHost.os_type === 'windows' ? 'warning' : ''">
                {{ selectedHost.os_type }}
              </el-tag>
              <span>{{ selectedHost.ip_address }}</span>
              <span v-if="selectedHost.agent_last_seen">最近心跳: {{ formatTime(selectedHost.agent_last_seen) }}</span>
            </div>
            <el-button
              v-if="selectedHost.os_type === 'linux'"
              type="primary"
              size="small"
              @click="triggerCollect"
              :loading="collecting"
            >
              🔄 触发采集
            </el-button>
          </div>

          <el-tabs v-model="activeTab" class="detail-tabs">
            <!-- 告警 -->
            <el-tab-pane label="🔔 告警" name="alerts">
              <div class="alert-list">
                <div v-for="a in hostAlerts" :key="a.id" class="alert-item" :class="'severity-' + a.severity">
                  <span class="alert-badge">{{ severityLabel(a.severity) }}</span>
                  <div class="alert-body">
                    <div class="alert-title">{{ a.title }}</div>
                    <div class="alert-desc">{{ a.description }}</div>
                    <div class="alert-meta">
                      <span>{{ a.alert_type }}</span>
                      <span>{{ formatTime(a.triggered_at) }}</span>
                    </div>
                  </div>
                </div>
                <div v-if="!hostAlerts.length" class="empty-hint">暂无告警 🎉</div>
              </div>
            </el-tab-pane>

            <!-- 漏洞 -->
            <el-tab-pane label="🕳️ 漏洞" name="vulns">
              <el-table :data="vulns" style="width:100%" size="small" :stripe="true">
                <el-table-column prop="cve_id" label="CVE" width="140" />
                <el-table-column prop="package" label="软件包" min-width="120" />
                <el-table-column prop="installed" label="安装版本" width="100" />
                <el-table-column prop="fixed" label="修复版本" width="100" />
                <el-table-column label="CVSS" width="80">
                  <template #default="{ row }">
                    <span :style="{ color: cvssColor(row.cvss) }">{{ row.cvss }}</span>
                  </template>
                </el-table-column>
                <el-table-column label="严重性" width="90">
                  <template #default="{ row }">
                    <el-tag :type="severityType(row.severity)" size="small">{{ row.severity }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="可利用" width="70">
                  <template #default="{ row }">
                    <span v-if="row.exploitable" style="color:#f56c6c">⚠️</span>
                    <span v-else>-</span>
                  </template>
                </el-table-column>
              </el-table>
              <div v-if="!vulns.length" class="empty-hint">未发现已知漏洞</div>
            </el-tab-pane>

            <!-- 进程 -->
            <el-tab-pane label="👾 可疑进程" name="processes">
              <el-table :data="processes" style="width:100%" size="small" :stripe="true">
                <el-table-column prop="pid" label="PID" width="60" />
                <el-table-column prop="name" label="进程名" width="120" />
                <el-table-column prop="exe_path" label="路径" min-width="180" />
                <el-table-column prop="user" label="用户" width="80" />
                <el-table-column label="风险" width="80">
                  <template #default="{ row }">
                    <el-tag :type="riskType(row.risk_level)" size="small">{{ row.risk_level }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="detection_rule" label="检测规则" width="140" />
                <el-table-column label="签名" width="70">
                  <template #default="{ row }">
                    <span v-if="row.signature_status" :style="{ color: row.signature_status === 'unsigned' ? '#f56c6c' : '#67c23a' }">
                      {{ row.signature_status }}
                    </span>
                  </template>
                </el-table-column>
                <el-table-column prop="detected_at" label="检测时间" width="160">
                  <template #default="{ row }">{{ formatTime(row.detected_at) }}</template>
                </el-table-column>
              </el-table>
              <div v-if="!processes.length" class="empty-hint">未发现可疑进程</div>
            </el-tab-pane>

            <!-- 病毒/木马 -->
            <el-tab-pane label="🦠 恶意软件" name="malware">
              <el-table :data="malware" style="width:100%" size="small" :stripe="true">
                <el-table-column prop="threat_name" label="威胁名称" min-width="180" />
                <el-table-column label="类型" width="90">
                  <template #default="{ row }">
                    <el-tag
                      :type="row.threat_type === 'trojan' ? 'danger' : row.threat_type === 'ransomware' ? 'danger' : 'warning'"
                      size="small"
                    >{{ threatTypeLabel(row.threat_type) }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="file_path" label="文件路径" min-width="200" />
                <el-table-column prop="scan_engine" label="引擎" width="90" />
                <el-table-column label="处理" width="90">
                  <template #default="{ row }">
                    <el-tag
                      :type="row.action_taken === 'quarantined' ? 'success' : row.action_taken === 'deleted' ? 'danger' : 'info'"
                      size="small"
                    >{{ actionLabel(row.action_taken) }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="detected_at" label="检测时间" width="160">
                  <template #default="{ row }">{{ formatTime(row.detected_at) }}</template>
                </el-table-column>
              </el-table>
              <div v-if="!malware.length" class="empty-hint">未检出恶意软件</div>
            </el-tab-pane>

            <!-- 登录事件 -->
            <el-tab-pane label="🔑 登录审计" name="logins">
              <el-table :data="logins" style="width:100%" size="small" :stripe="true">
                <el-table-column label="类型" width="90">
                  <template #default="{ row }">
                    <el-tag
                      :type="row.event_type === 'bruteforce' ? 'danger' : row.event_type === 'failure' ? 'warning' : 'success'"
                      size="small"
                    >{{ loginTypeLabel(row.event_type) }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="username" label="用户名" width="100" />
                <el-table-column prop="source_ip" label="来源IP" width="140" />
                <el-table-column prop="service" label="服务" width="70" />
                <el-table-column prop="failure_count" label="失败次数" width="80" />
                <el-table-column label="可疑" width="70">
                  <template #default="{ row }">
                    <span v-if="row.is_suspicious" style="color:#f56c6c">⚠️</span>
                    <span v-else>-</span>
                  </template>
                </el-table-column>
                <el-table-column prop="suspicion_reason" label="原因" min-width="140" />
                <el-table-column label="时间" width="160">
                  <template #default="{ row }">{{ formatTime(row.detected_at) }}</template>
                </el-table-column>
              </el-table>
              <div v-if="!logins.length" class="empty-hint">无登录事件</div>
            </el-tab-pane>
          </el-tabs>
        </template>
      </div>
    </div>

    <!-- 添加主机对话框 -->
    <el-dialog v-model="addHostVisible" title="添加监控主机" width="500px">
      <el-form :model="newHost" label-position="top">
        <el-form-item label="主机名" required>
          <el-input v-model="newHost.hostname" placeholder="web-server-01" />
        </el-form-item>
        <el-form-item label="IP 地址" required>
          <el-input v-model="newHost.ip_address" placeholder="192.168.1.100" />
        </el-form-item>
        <el-form-item label="操作系统">
          <el-radio-group v-model="newHost.os_type">
            <el-radio value="linux">Linux</el-radio>
            <el-radio value="windows">Windows</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="重要性">
          <el-radio-group v-model="newHost.importance">
            <el-radio :value="1">低</el-radio>
            <el-radio :value="2">中</el-radio>
            <el-radio :value="3">高</el-radio>
          </el-radio-group>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="addHostVisible = false">取消</el-button>
        <el-button type="primary" @click="addHost" :loading="adding">确认添加</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, onMounted, computed } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../api/index.js'

// ---------- 主机管理 ----------
const hosts = ref([])
const selectedHost = ref(null)
const collecting = ref(false)
const adding = ref(false)
const addHostVisible = ref(false)
const activeTab = ref('alerts')

const newHost = ref({
  hostname: '',
  ip_address: '',
  os_type: 'linux',
  importance: 2,
})

// ---------- 详情数据 ----------
const hostAlerts = ref([])
const vulns = ref([])
const processes = ref([])
const malware = ref([])
const logins = ref([])

const hostAlertCount = computed(() => hostAlerts.value.length)
const vulnCount = computed(() => vulns.value.length)

// ---------- 加载主机列表 ----------
async function loadHosts() {
  try {
    const res = await api.get('/hosts')
    hosts.value = res.data || []
  } catch(e) {
    console.error('加载主机失败', e)
  }
}

// ---------- 选择主机，加载详情 ----------
async function selectHost(host) {
  selectedHost.value = host
  activeTab.value = 'alerts'
  await Promise.all([
    loadAlerts(host.id),
    loadVulns(host.id),
    loadProcesses(host.id),
    loadMalware(host.id),
    loadLogins(host.id),
  ])
}

async function loadAlerts(hostId) {
  try {
    const res = await api.get(`/hosts/alerts?host_id=${hostId}`)
    hostAlerts.value = res.data || []
  } catch(e) { console.error(e) }
}

async function loadVulns(hostId) {
  try {
    const res = await api.get(`/hosts/${hostId}/vulnerabilities`)
    vulns.value = res.data || []
  } catch(e) { console.error(e) }
}

async function loadProcesses(hostId) {
  try {
    const res = await api.get(`/hosts/${hostId}/processes`)
    processes.value = res.data || []
  } catch(e) { console.error(e) }
}

async function loadMalware(hostId) {
  try {
    const res = await api.get(`/hosts/${hostId}/malware`)
    malware.value = res.data || []
  } catch(e) { console.error(e) }
}

async function loadLogins(hostId) {
  try {
    const res = await api.get(`/hosts/${hostId}/logins`)
    logins.value = res.data || []
  } catch(e) { console.error(e) }
}

// ---------- 操作 ----------
async function triggerCollect() {
  collecting.value = true
  try {
    const res = await api.post(`/hosts/${selectedHost.value.id}/collect`)
    ElMessage.success('采集完成: ' + JSON.stringify(res))
    await selectHost(selectedHost.value)
  } catch(e) {
    ElMessage.error('采集失败: ' + (e.response?.data?.detail || e.message))
  } finally {
    collecting.value = false
  }
}

async function addHost() {
  if (!newHost.value.hostname || !newHost.value.ip_address) {
    return ElMessage.warning('请填写主机名和IP')
  }
  adding.value = true
  try {
    await api.post('/hosts', newHost.value)
    ElMessage.success('主机已添加')
    addHostVisible.value = false
    newHost.value = { hostname: '', ip_address: '', os_type: 'linux', importance: 2 }
    await loadHosts()
  } catch(e) {
    ElMessage.error('添加失败: ' + (e.response?.data?.detail || e.message))
  } finally {
    adding.value = false
  }
}

// ---------- 工具函数 ----------
function formatTime(t) {
  if (!t) return '-'
  try { return new Date(t).toLocaleString('zh-CN') } catch { return t }
}

function severityLabel(s) {
  const m = { critical: '严重', high: '高危', warning: '警告', info: '信息', medium: '中危', low: '低危' }
  return m[s] || s
}

function severityType(s) {
  const m = { CRITICAL: 'danger', HIGH: 'danger', MEDIUM: 'warning', LOW: 'info', NONE: '' }
  return m[s] || 'info'
}

function cvssColor(score) {
  if (!score) return '#909399'
  if (score >= 9) return '#f56c6c'
  if (score >= 7) return '#e6a23c'
  if (score >= 4) return '#409eff'
  return '#67c23a'
}

function riskType(r) {
  const m = { critical: 'danger', high: 'danger', medium: 'warning', low: 'info' }
  return m[r] || 'info'
}

function threatTypeLabel(t) {
  const m = { virus: '病毒', trojan: '木马', rootkit: 'Rootkit', adware: '广告软件', ransomware: '勒索病毒' }
  return m[t] || t
}

function actionLabel(a) {
  const m = { quarantined: '已隔离', deleted: '已删除', ignored: '已忽略' }
  return m[a] || a
}

function loginTypeLabel(t) {
  const m = { success: '成功', failure: '失败', bruteforce: '暴力破解' }
  return m[t] || t
}

// ---------- 初始化 ----------
onMounted(loadHosts)
</script>

<style scoped>
.hosts-page {
  min-height: calc(100vh - 48px);
}

/* stats */
.stats-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 16px;
  margin-bottom: 20px;
}
.stat-card {
  background: rgba(255,255,255,0.04);
  border: 1px solid rgba(255,255,255,0.08);
  border-radius: 8px;
  padding: 20px;
  text-align: center;
  transition: 0.2s;
}
.stat-card:hover { border-color: rgba(255,255,255,0.2); }
.stat-value {
  font-size: 32px;
  font-weight: 700;
  margin-bottom: 4px;
}
.stat-label { font-size: 13px; color: rgba(255,255,255,0.5); }
.stat-card.online .stat-value { color: #67c23a; }
.stat-card.critical .stat-value { color: #f56c6c; }
.stat-card.high .stat-value { color: #e6a23c; }
.stat-card.info .stat-value { color: #409eff; }

/* layout */
.hosts-layout {
  display: grid;
  grid-template-columns: 280px 1fr;
  gap: 20px;
  min-height: 500px;
}

/* host list */
.host-list-panel {
  background: rgba(255,255,255,0.03);
  border: 1px solid rgba(255,255,255,0.06);
  border-radius: 8px;
  overflow: hidden;
}
.panel-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 14px 16px;
  border-bottom: 1px solid rgba(255,255,255,0.06);
}
.panel-header h3 { font-size: 14px; color: rgba(255,255,255,0.8); margin: 0; }
.host-list { overflow-y: auto; max-height: 65vh; }
.host-item {
  padding: 12px 16px;
  cursor: pointer;
  border-bottom: 1px solid rgba(255,255,255,0.04);
  transition: 0.15s;
}
.host-item:hover { background: rgba(64,158,255,0.06); }
.host-item.active {
  background: rgba(64,158,255,0.12);
  border-left: 3px solid #409eff;
}
.host-item-top {
  display: flex;
  align-items: center;
  gap: 10px;
}
.host-icon { font-size: 20px; }
.host-item-info { flex: 1; min-width: 0; }
.host-name {
  font-size: 14px;
  color: rgba(255,255,255,0.9);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.host-ip {
  font-size: 12px;
  color: rgba(255,255,255,0.4);
  margin-top: 2px;
}
.host-status {
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 10px;
  background: rgba(255,255,255,0.08);
}
.host-status.online { color: #67c23a; background: rgba(103,194,58,0.15); }
.host-status.offline { color: #909399; background: rgba(144,147,153,0.15); }
.host-status.unknown { color: rgba(255,255,255,0.4); background: rgba(255,255,255,0.05); }
.host-item-meta {
  margin-top: 6px;
  font-size: 11px;
  color: rgba(255,255,255,0.35);
  display: flex;
  gap: 10px;
  align-items: center;
}
.tag-critical {
  background: rgba(245,108,108,0.2);
  color: #f56c6c;
  padding: 0 6px;
  border-radius: 3px;
  font-size: 10px;
}

/* detail panel */
.host-detail-panel {
  background: rgba(255,255,255,0.03);
  border: 1px solid rgba(255,255,255,0.06);
  border-radius: 8px;
  padding: 20px;
}
.detail-header {
  display: flex;
  align-items: center;
  gap: 16px;
  margin-bottom: 16px;
  flex-wrap: wrap;
}
.detail-header h2 {
  font-size: 18px;
  color: #fff;
  margin: 0;
}
.detail-meta {
  font-size: 13px;
  color: rgba(255,255,255,0.5);
  display: flex;
  gap: 12px;
  align-items: center;
  flex: 1;
}

/* tabs override */
.detail-tabs {
  --el-tabs-header-height: 36px;
}
:deep(.el-tabs__item) {
  color: rgba(255,255,255,0.55) !important;
  font-size: 13px;
}
:deep(.el-tabs__item.is-active) {
  color: #409eff !important;
}
:deep(.el-tabs__active-bar) {
  background-color: #409eff;
}
:deep(.el-tabs__nav-wrap::after) {
  background-color: rgba(255,255,255,0.06);
}

/* alert list */
.alert-list {
  max-height: 50vh;
  overflow-y: auto;
}
.alert-item {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 12px;
  border-bottom: 1px solid rgba(255,255,255,0.05);
  border-radius: 6px;
  margin-bottom: 6px;
}
.alert-item:hover { background: rgba(255,255,255,0.03); }
.alert-item.severity-critical { border-left: 3px solid #f56c6c; }
.alert-item.severity-high { border-left: 3px solid #e6a23c; }
.alert-item.severity-warning { border-left: 3px solid #409eff; }
.alert-item.severity-medium { border-left: 3px solid #409eff; }
.alert-item.severity-info { border-left: 3px solid #909399; }
.alert-item.severity-low { border-left: 3px solid #909399; }
.alert-badge {
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 3px;
  white-space: nowrap;
  margin-top: 2px;
}
.severity-critical .alert-badge { background: rgba(245,108,108,0.2); color: #f56c6c; }
.severity-high .alert-badge { background: rgba(230,162,60,0.2); color: #e6a23c; }
.severity-warning .alert-badge, .severity-medium .alert-badge { background: rgba(64,158,255,0.2); color: #409eff; }
.severity-info .alert-badge, .severity-low .alert-badge { background: rgba(144,147,153,0.2); color: #909399; }
.alert-body { flex: 1; min-width: 0; }
.alert-title { font-size: 14px; color: rgba(255,255,255,0.85); margin-bottom: 4px; }
.alert-desc { font-size: 12px; color: rgba(255,255,255,0.45); margin-bottom: 4px; }
.alert-meta {
  font-size: 11px;
  color: rgba(255,255,255,0.3);
  display: flex;
  gap: 12px;
}

/* table overrides for dark theme */
:deep(.el-table) {
  background: transparent;
  --el-table-bg-color: transparent;
  --el-table-tr-bg-color: transparent;
  --el-table-header-bg-color: rgba(255,255,255,0.04);
  --el-table-row-hover-bg-color: rgba(64,158,255,0.06);
  --el-table-border-color: rgba(255,255,255,0.06);
}
:deep(.el-table th.el-table__cell) {
  background: rgba(255,255,255,0.04);
  color: rgba(255,255,255,0.55);
  font-size: 12px;
  font-weight: 500;
}
:deep(.el-table td.el-table__cell) {
  color: rgba(255,255,255,0.7);
  font-size: 13px;
}
:deep(.el-table--striped .el-table__body tr.el-table__row--striped td.el-table__cell) {
  background: rgba(255,255,255,0.02);
}

/* empty */
.empty-state {
  text-align: center;
  padding: 80px 20px;
  color: rgba(255,255,255,0.3);
}
.empty-icon { font-size: 60px; margin-bottom: 16px; }
.empty-state p { font-size: 15px; }
.empty-hint {
  text-align: center;
  padding: 40px 20px;
  color: rgba(255,255,255,0.25);
  font-size: 14px;
}

/* dialog */
:deep(.el-dialog) {
  background: #111536;
  border: 1px solid rgba(255,255,255,0.08);
}
:deep(.el-dialog__title) {
  color: #fff;
}
</style>
