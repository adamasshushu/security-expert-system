<template>
  <div class="dashboard">
    <h1 class="page-title">🛡️ 安全监控大屏</h1>

    <!-- 统计卡片 — 点击跳转 -->
    <div class="stats-grid">
      <div class="stat-card critical clickable" @click="$router.push('/alerts')">
        <div class="stat-value">{{ stats.criticalAlerts }}</div>
        <div class="stat-label">🔔 严重告警</div>
        <div class="stat-hint">点击查看 →</div>
      </div>
      <div class="stat-card high clickable" @click="$router.push('/alerts')">
        <div class="stat-value">{{ stats.highAlerts }}</div>
        <div class="stat-label">⚠️ 高危告警</div>
        <div class="stat-hint">点击查看 →</div>
      </div>
      <div class="stat-card info clickable" @click="$router.push('/devices')">
        <div class="stat-value">{{ stats.totalDevices }}</div>
        <div class="stat-label">🖥️ 网络设备</div>
        <div class="stat-hint">点击管理 →</div>
      </div>
      <div class="stat-card host clickable" @click="$router.push('/hosts')">
        <div class="stat-value">{{ stats.hostCount }}</div>
        <div class="stat-label">💻 监控主机</div>
        <div class="stat-hint">点击查看 →</div>
      </div>
    </div>

    <!-- 第二行统计 -->
    <div class="stats-grid stats-row2">
      <div class="stat-card warn clickable" @click="$router.push('/knowledge')">
        <div class="stat-value">{{ stats.cveCount }}</div>
        <div class="stat-label">📚 CVE 漏洞库</div>
        <div class="stat-hint">点击搜索 →</div>
      </div>
      <div class="stat-card danger clickable" @click="$router.push('/hosts')">
        <div class="stat-value">{{ stats.hostAlertCount }}</div>
        <div class="stat-label">🦠 主机告警</div>
        <div class="stat-hint">点击处置 →</div>
      </div>
      <div class="stat-card purple clickable" @click="$router.push('/ai')">
        <div class="stat-value">🤖</div>
        <div class="stat-label">AI 安全分析</div>
        <div class="stat-hint">点击对话 →</div>
      </div>
      <div class="stat-card green clickable" @click="$router.push('/playbooks')">
        <div class="stat-value">{{ stats.playbookCount }}</div>
        <div class="stat-label">📋 应急预案</div>
        <div class="stat-hint">点击管理 →</div>
      </div>
    </div>

    <!-- 快速导航 -->
    <div class="quick-nav">
      <span class="quick-nav-label">快速跳转:</span>
      <router-link to="/topology" class="quick-link">🗺️ 拓扑</router-link>
      <router-link to="/expert" class="quick-link">🧠 专家分析</router-link>
      <router-link to="/policies" class="quick-link">🔐 策略</router-link>
      <router-link to="/knowledge" class="quick-link">📚 知识库</router-link>
    </div>

    <!-- 三栏布局 -->
    <div class="dashboard-grid">
      <!-- 告警时间线 — 点击跳转 -->
      <div class="panel">
        <div class="panel-header">
          <h3>🔔 实时告警</h3>
          <el-button text size="small" @click="$router.push('/alerts')">全部 →</el-button>
        </div>
        <div class="alert-list">
          <div v-for="a in alerts" :key="a.id" class="alert-item clickable"
               :class="'severity-' + a.severity"
               @click="$router.push('/alerts')">
            <div class="alert-severity-tag">{{ severityLabel(a.severity) }}</div>
            <div class="alert-info">
              <div class="alert-title">{{ a.title }}</div>
              <div class="alert-time">{{ formatTime(a.triggered_at) }}</div>
            </div>
            <div class="alert-stage" v-if="a.attack_stage">{{ a.attack_stage }}</div>
            <span class="alert-arrow">→</span>
          </div>
        </div>
      </div>

      <!-- 根因分析 — 点击跳转 -->
      <div class="panel clickable" @click="$router.push('/expert')">
        <div class="panel-header">
          <h3>🧠 根因分析</h3>
          <el-button text size="small" @click.stop="$router.push('/expert')">详情 →</el-button>
        </div>
        <div v-if="rootCause" class="root-cause-card">
          <div class="rc-header">
            <div class="rc-confidence">
              {{ (rootCause.confidence * 100).toFixed(0) }}%
              <span class="rc-label">置信度</span>
            </div>
            <div class="rc-status" :class="rootCause.confidence > 0.5 ? 'high' : 'medium'">
              {{ rootCause.confidence > 0.5 ? '⚠️ 高可信' : '🔍 待验证' }}
            </div>
          </div>
          <div class="rc-explanation">{{ rootCause.explanation }}</div>
          <div class="rc-actions">
            <div v-for="(act, i) in rootCause.recommended_actions?.slice(0,3)" :key="i" class="action-item">
              {{ act }}
            </div>
          </div>
        </div>
        <div v-else class="empty-state">点击进入专家分析 →</div>
      </div>
    </div>

    <!-- 攻击路径 + 主机安全概览 -->
    <div class="dashboard-grid" style="margin-top:16px">
      <div class="panel clickable" @click="$router.push('/topology')">
        <div class="panel-header">
          <h3>🗺️ 攻击路径预测</h3>
          <el-button text size="small" @click.stop="$router.push('/topology')">拓扑图 →</el-button>
        </div>
        <div v-if="attackPaths.length" class="attack-path-list">
          <div v-for="(p, i) in attackPaths" :key="i" class="path-item">
            <span class="path-risk" :class="p.risk_level">{{ p.risk_level }}</span>
            <span class="path-prob">概率 {{ (p.probability * 100).toFixed(1) }}%</span>
            <span class="path-desc">{{ p.description }}</span>
          </div>
        </div>
        <div v-else class="empty-state">暂无攻击路径 — 点击刷新攻击图 →</div>
      </div>

      <div class="panel clickable" @click="$router.push('/hosts')">
        <div class="panel-header">
          <h3>💻 主机安全态势</h3>
          <el-button text size="small" @click.stop="$router.push('/hosts')">详情 →</el-button>
        </div>
        <div class="host-summary">
          <div class="host-stat-row">
            <div class="host-stat">
              <div class="hs-value online">{{ stats.hostOnline }}</div>
              <div class="hs-label">在线</div>
            </div>
            <div class="host-stat">
              <div class="hs-value critical">{{ stats.hostVulnCount }}</div>
              <div class="hs-label">漏洞</div>
            </div>
            <div class="host-stat">
              <div class="hs-value high">{{ stats.malwareCount }}</div>
              <div class="hs-label">恶意软件</div>
            </div>
            <div class="host-stat">
              <div class="hs-value warn">{{ stats.processCount }}</div>
              <div class="hs-label">可疑进程</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import api from '../api/index.js'

const router = useRouter()
const stats = ref({
  criticalAlerts: 0, highAlerts: 0, totalDevices: 0, cveCount: 0,
  hostCount: 0, hostAlertCount: 0, hostOnline: 0, hostVulnCount: 0,
  malwareCount: 0, processCount: 0, playbookCount: 0,
})
const alerts = ref([])
const rootCause = ref(null)
const attackPaths = ref([])

onMounted(async () => {
  try {
    const [devicesRes, alertRes, cveRes, hostsRes, hostAlertsRes, playbooksRes] = await Promise.all([
      api.get('/devices?page_size=1'),
      api.get('/alerts?status=open&page_size=10'),
      api.get('/knowledge/cves?limit=1'),
      api.get('/hosts'),
      api.get('/hosts/alerts?status=open'),
      api.get('/playbooks'),
    ])

    stats.value.totalDevices = devicesRes.total || 0
    stats.value.cveCount = cveRes.total || 0
    alerts.value = (alertRes.data || []).slice(0, 8)

    const criticalAlerts = alerts.value.filter(a => a.severity === 'critical').length
    const highAlerts = alerts.value.filter(a => a.severity === 'high').length
    stats.value.criticalAlerts = criticalAlerts
    stats.value.highAlerts = highAlerts

    // 主机统计
    const hostData = hostsRes.data || []
    stats.value.hostCount = hostsRes.total || hostData.length
    stats.value.hostOnline = hostData.filter(h => h.status === 'online').length
    stats.value.hostAlertCount = hostAlertsRes.total || (hostAlertsRes.data || []).length
    stats.value.playbookCount = playbooksRes.total || (playbooksRes.data || []).length

    // 获取更多主机数据
    if (hostData.length) {
      const hid = hostData[0].id
      const [vulnsRes, procsRes, malRes] = await Promise.all([
        api.get(`/hosts/${hid}/vulnerabilities`),
        api.get(`/hosts/${hid}/processes`),
        api.get(`/hosts/${hid}/malware`),
      ])
      stats.value.hostVulnCount = vulnsRes.total || 0
      stats.value.processCount = procsRes.total || 0
      stats.value.malwareCount = malRes.total || 0
    }

    // 根因分析
    const alertIds = alerts.value.map(a => a.id)
    if (alertIds.length >= 3) {
      try {
        const res = await api.post('/expert/root-cause', { alert_ids: alertIds.slice(0, 14), max_hypotheses: 1 })
        if (res.hypotheses?.length) rootCause.value = res.hypotheses[0]
      } catch(e) {}
    }
  } catch (e) {}
})

function severityLabel(s) {
  const map = { critical: '严重', high: '高危', warning: '警告', info: '信息' }
  return map[s] || s
}

function formatTime(t) {
  if (!t) return ''
  return new Date(t).toLocaleString('zh-CN', { month:'numeric', day:'numeric', hour:'2-digit', minute:'2-digit' })
}
</script>

<style scoped>
.dashboard { max-width: 1400px; }
.page-title { font-size: 22px; color: #fff; margin-bottom: 20px; }

/* Stats */
.stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 16px; }
.stats-row2 { margin-bottom: 20px; }
.stat-card {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 12px; padding: 20px; text-align: center;
  transition: all 0.2s; position: relative;
}
.stat-card.clickable { cursor: pointer; }
.stat-card.clickable:hover {
  border-color: rgba(255,255,255,0.25);
  background: rgba(255,255,255,0.06);
  transform: translateY(-2px);
  box-shadow: 0 4px 20px rgba(0,0,0,0.3);
}
.stat-value { font-size: 36px; font-weight: 700; }
.stat-label { font-size: 13px; color: rgba(255,255,255,0.5); margin-top: 4px; }
.stat-hint {
  font-size: 11px; color: rgba(255,255,255,0.2); margin-top: 6px;
  opacity: 0; transition: opacity 0.2s;
}
.stat-card.clickable:hover .stat-hint { opacity: 1; }
.stat-card.critical .stat-value { color: #f56c6c; }
.stat-card.high .stat-value { color: #e6a23c; }
.stat-card.info .stat-value { color: #409EFF; }
.stat-card.host .stat-value { color: #67c23a; }
.stat-card.warn .stat-value { color: #67c23a; }
.stat-card.danger .stat-value { color: #f56c6c; }
.stat-card.purple .stat-value { color: #a78bfa; }
.stat-card.green .stat-value { color: #34d399; }

/* Quick nav */
.quick-nav {
  display: flex; align-items: center; gap: 8px;
  margin-bottom: 20px; flex-wrap: wrap;
}
.quick-nav-label { font-size: 13px; color: rgba(255,255,255,0.4); }
.quick-link {
  padding: 6px 14px; border-radius: 6px;
  background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.08);
  color: rgba(255,255,255,0.65); font-size: 13px; text-decoration: none;
  transition: all 0.2s;
}
.quick-link:hover {
  border-color: #409EFF; color: #409EFF;
  background: rgba(64,158,255,0.08);
}

/* Grid */
.dashboard-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }

/* Panel */
.panel {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 12px; padding: 20px;
  transition: all 0.2s;
}
.panel.clickable { cursor: pointer; }
.panel.clickable:hover {
  border-color: rgba(255,255,255,0.2);
  background: rgba(255,255,255,0.05);
}
.panel-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
.panel-header h3 { font-size: 15px; color: #fff; margin: 0; }

/* Alerts */
.alert-list { display: flex; flex-direction: column; gap: 8px; }
.alert-item {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 12px; border-radius: 8px;
  background: rgba(255,255,255,0.02);
  border-left: 3px solid transparent;
  transition: all 0.15s;
}
.alert-item.clickable { cursor: pointer; }
.alert-item.clickable:hover { background: rgba(255,255,255,0.05); }
.alert-item.severity-critical { border-left-color: #f56c6c; }
.alert-item.severity-high { border-left-color: #e6a23c; }
.alert-item.severity-warning { border-left-color: #409EFF; }
.alert-severity-tag {
  font-size: 11px; padding: 2px 7px; border-radius: 4px; white-space: nowrap;
}
.severity-critical .alert-severity-tag { background: rgba(245,108,108,0.2); color: #f56c6c; }
.severity-high .alert-severity-tag { background: rgba(230,162,60,0.2); color: #e6a23c; }
.alert-info { flex: 1; min-width: 0; }
.alert-title { font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.alert-time { font-size: 11px; color: rgba(255,255,255,0.4); }
.alert-stage { font-size: 11px; color: rgba(255,255,255,0.35); font-style: italic; }
.alert-arrow { font-size: 12px; color: rgba(255,255,255,0.2); opacity: 0; transition: opacity 0.15s; }
.alert-item.clickable:hover .alert-arrow { opacity: 1; }

/* Root cause */
.root-cause-card { }
.rc-header { display: flex; align-items: center; gap: 16px; margin-bottom: 12px; }
.rc-confidence { font-size: 36px; font-weight: 700; color: #409EFF; }
.rc-label { font-size: 12px; color: rgba(255,255,255,0.5); display: block; }
.rc-status { font-size: 13px; padding: 4px 10px; border-radius: 4px; }
.rc-status.high { background: rgba(245,108,108,0.15); color: #f56c6c; }
.rc-status.medium { background: rgba(230,162,60,0.15); color: #e6a23c; }
.rc-explanation { font-size: 13px; color: rgba(255,255,255,0.8); line-height: 1.6; margin-bottom: 12px; }
.rc-actions { display: flex; flex-direction: column; gap: 6px; }
.action-item {
  font-size: 12px; padding: 6px 10px; background: rgba(64,158,255,0.08);
  border-radius: 6px; color: rgba(255,255,255,0.7);
}

/* Attack paths */
.attack-path-list { display: flex; flex-direction: column; gap: 8px; }
.path-item {
  display: flex; align-items: center; gap: 12px;
  padding: 10px; background: rgba(255,255,255,0.02); border-radius: 8px;
}
.path-risk { font-size: 11px; padding: 2px 8px; border-radius: 4px; text-transform: uppercase; }
.path-risk.critical { background: rgba(245,108,108,0.2); color: #f56c6c; }
.path-risk.high { background: rgba(230,162,60,0.2); color: #e6a23c; }
.path-risk.medium { background: rgba(64,158,255,0.2); color: #409EFF; }
.path-prob { font-size: 12px; color: rgba(255,255,255,0.5); white-space: nowrap; }
.path-desc { font-size: 12px; color: rgba(255,255,255,0.7); flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

/* Host summary */
.host-summary { padding: 5px 0; }
.host-stat-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
.host-stat { text-align: center; }
.hs-value { font-size: 28px; font-weight: 700; margin-bottom: 4px; }
.hs-label { font-size: 12px; color: rgba(255,255,255,0.4); }
.hs-value.online { color: #67c23a; }
.hs-value.critical { color: #f56c6c; }
.hs-value.high { color: #e6a23c; }
.hs-value.warn { color: #409eff; }

.empty-state { padding: 30px; text-align: center; color: rgba(255,255,255,0.3); font-size: 14px; }
</style>
