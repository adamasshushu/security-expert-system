<template>
  <div class="expert-page">
    <h1 class="page-title">🧠 专家分析</h1>
    <el-tabs v-model="activeTab" type="border-card" class="expert-tabs">
      <el-tab-pane label="根因分析" name="rootcause">
        <div class="tab-content">
          <div class="input-section">
            <el-select v-model="selectedAlertIds" multiple placeholder="选择告警进行分析" style="width:500px">
              <el-option v-for="a in alerts" :key="a.id" :label="`#${a.id} ${a.title}`" :value="a.id" />
            </el-select>
            <el-button type="primary" @click="runRootCause" :loading="rcLoading" :disabled="selectedAlertIds.length<2">
              开始因果推理
            </el-button>
          </div>
          <div v-if="rootCauses.length" class="results">
            <div v-for="(h, i) in rootCauses" :key="i" class="hypothesis-card">
              <div class="hc-header">
                <span class="hc-rank">#{{ i+1 }}</span>
                <span class="hc-confidence">{{ (h.confidence*100).toFixed(0) }}%</span>
                <el-tag :type="h.confidence>0.5?'danger':'warning'" size="small">
                  {{ h.confidence>0.5?'高可信':'待验证' }}
                </el-tag>
              </div>
              <div class="hc-body">
                <p>{{ h.explanation }}</p>
                <div class="hc-evidence">
                  <div v-for="(step, j) in h.evidence_chain" :key="j" class="evidence-step">{{ step }}</div>
                </div>
              </div>
              <div class="hc-actions">
                <strong>🛡️ 处置建议:</strong>
                <ul><li v-for="(a,k) in h.recommended_actions" :key="k">{{ a }}</li></ul>
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="攻击路径预测" name="attackpath">
        <div class="tab-content">
          <div class="input-section">
            <el-select v-model="compromisedIds" multiple placeholder="选择已攻陷设备" style="width:500px">
              <el-option v-for="d in devices" :key="d.id" :label="d.name" :value="d.id" />
            </el-select>
            <el-button type="danger" @click="runAttackPaths" :loading="apLoading">
              预测攻击路径
            </el-button>
          </div>
          <div v-if="paths.length" class="path-results">
            <div v-for="(p, i) in paths" :key="i" class="path-card">
              <div class="path-header">
                <span class="path-risk" :class="p.risk_level">{{ p.risk_level }}</span>
                <span class="path-prob">成功率 {{ (p.probability*100).toFixed(1) }}%</span>
              </div>
              <div class="path-desc">{{ p.description }}</div>
              <div class="path-techs" v-if="p.techniques?.length">
                <el-tag v-for="t in p.techniques" :key="t" size="small" effect="dark">{{ t }}</el-tag>
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="告警降噪" name="noise">
        <div class="tab-content">
          <el-button type="primary" @click="runNoiseReduction" :loading="nrLoading">
            检测告警风暴 & 自动降噪
          </el-button>
          <div v-if="noiseResult" class="noise-result">
            <div class="noise-stat">
              <span class="ns-value">{{ noiseResult.suppressed_count }}</span>
              <span class="ns-label">已抑制告警</span>
            </div>
            <div v-if="Object.keys(noiseResult.correlation_groups||{}).length" style="margin-top:12px">
              <h4>关联组:</h4>
              <div v-for="(count, group) in noiseResult.correlation_groups" :key="group" class="corr-group">
                {{ group }}: {{ count }} 条告警
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import api from '../api/index.js'

const activeTab = ref('rootcause')
const alerts = ref([])
const devices = ref([])
const selectedAlertIds = ref([])
const compromisedIds = ref([])
const rootCauses = ref([])
const paths = ref([])
const noiseResult = ref(null)
const rcLoading = ref(false)
const apLoading = ref(false)
const nrLoading = ref(false)

onMounted(async () => {
  const [aRes, dRes] = await Promise.all([
    api.get('/alerts?page_size=50'),
    api.get('/devices?page_size=50'),
  ])
  alerts.value = aRes.data || []
  devices.value = dRes.data || []
  selectedAlertIds.value = alerts.value.slice(0,14).map(a=>a.id)
  compromisedIds.value = devices.value.filter(d=>d.type?.includes('firewall')).map(d=>d.id)
})

async function runRootCause() {
  rcLoading.value = true
  try {
    const res = await api.post('/expert/root-cause', {
      alert_ids: selectedAlertIds.value,
      max_hypotheses: 3,
    })
    rootCauses.value = res.hypotheses || []
  } finally { rcLoading.value = false }
}

async function runAttackPaths() {
  apLoading.value = true
  try {
    const res = await api.post('/expert/attack-paths', {
      compromised_device_ids: compromisedIds.value,
      max_paths: 5,
    })
    paths.value = res.attack_paths || []
  } finally { apLoading.value = false }
}

async function runNoiseReduction() {
  nrLoading.value = true
  try {
    noiseResult.value = await api.post('/expert/reduce-noise', alerts.value.map(a=>a.id))
  } finally { nrLoading.value = false }
}
</script>

<style scoped>
.expert-page { max-width: 1400px; }
.page-title { font-size: 22px; color: #fff; margin-bottom: 20px; }
.expert-tabs { background: transparent; border: none; }
.tab-content { padding: 20px 0; }
.input-section { display: flex; gap: 12px; margin-bottom: 20px; }

.hypothesis-card {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 12px; padding: 20px; margin-bottom: 12px;
}
.hc-header { display: flex; gap: 12px; align-items: center; margin-bottom: 12px; }
.hc-rank { font-size: 20px; font-weight: 700; color: #409EFF; }
.hc-confidence { font-size: 28px; font-weight: 700; }
.hc-body p { color: rgba(255,255,255,0.8); line-height: 1.6; margin-bottom: 12px; }
.hc-evidence { margin-top: 8px; }
.evidence-step { font-size: 12px; color: rgba(255,255,255,0.5); padding: 3px 0; font-family: monospace; }
.hc-actions { margin-top: 12px; padding: 12px; background: rgba(64,158,255,0.05); border-radius: 8px; }
.hc-actions ul { margin: 8px 0 0 20px; }
.hc-actions li { color: rgba(255,255,255,0.7); font-size: 13px; padding: 2px 0; }

.path-results { display: flex; flex-direction: column; gap: 12px; }
.path-card {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 12px; padding: 16px;
}
.path-header { display: flex; gap: 12px; align-items: center; margin-bottom: 8px; }
.path-risk { font-size: 12px; padding: 2px 10px; border-radius: 4px; text-transform: uppercase; font-weight: 600; }
.path-risk.critical { background: rgba(245,108,108,0.2); color: #f56c6c; }
.path-risk.high { background: rgba(230,162,60,0.2); color: #e6a23c; }
.path-risk.medium { background: rgba(64,158,255,0.2); color: #409EFF; }
.path-prob { color: rgba(255,255,255,0.5); font-size: 13px; }
.path-desc { color: rgba(255,255,255,0.7); font-size: 13px; margin-bottom: 8px; }
.path-techs { display: flex; gap: 6px; flex-wrap: wrap; }

.noise-result { margin-top: 20px; }
.noise-stat { display: flex; flex-direction: column; align-items: center; }
.ns-value { font-size: 48px; font-weight: 700; color: #67c23a; }
.ns-label { color: rgba(255,255,255,0.5); font-size: 14px; }
.corr-group { font-size: 13px; color: rgba(255,255,255,0.6); padding: 4px 0; }
</style>
