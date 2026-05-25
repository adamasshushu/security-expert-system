<template>
  <div>
    <h1 class="page-title">📚 知识库</h1>
    <el-tabs v-model="tab" type="border-card">
      <!-- CVE 漏洞库 -->
      <el-tab-pane label="CVE 漏洞库" name="cve">
        <div class="filters">
          <el-input v-model="cveKeyword" placeholder="搜索CVE" size="small" style="width:200px" clearable @change="loadCVEs" />
          <el-select v-model="cveSeverity" placeholder="严重度" size="small" style="width:120px" clearable @change="loadCVEs">
            <el-option label="CRITICAL" value="CRITICAL" /><el-option label="HIGH" value="HIGH" />
            <el-option label="MEDIUM" value="MEDIUM" />
          </el-select>
          <el-button size="small" @click="loadCVEs">搜索</el-button>
        </div>
        <el-table :data="cves" style="width:100%" row-key="cve_id"
                  :header-cell-style="{background:'rgba(255,255,255,0.03)',color:'rgba(255,255,255,0.7)'}"
                  :cell-style="{background:'transparent',color:'rgba(255,255,255,0.8)'}">
          <el-table-column prop="cve_id" label="CVE ID" width="150" />
          <el-table-column prop="description" label="描述" min-width="300" show-overflow-tooltip />
          <el-table-column label="严重度" width="100">
            <template #default="{row}">
              <el-tag :type="row.severity==='CRITICAL'?'danger':row.severity==='HIGH'?'warning':'info'" size="small">
                {{ row.severity }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="cvss_score" label="CVSS" width="80" />
        </el-table>
      </el-tab-pane>

      <!-- MITRE ATT&CK -->
      <el-tab-pane label="MITRE ATT&CK" name="attck">
        <el-table :data="techniques" style="width:100%" row-key="technique_id"
                  :header-cell-style="{background:'rgba(255,255,255,0.03)',color:'rgba(255,255,255,0.7)'}"
                  :cell-style="{background:'transparent',color:'rgba(255,255,255,0.8)'}">
          <el-table-column prop="technique_id" label="ID" width="100" />
          <el-table-column prop="name" label="名称" width="200" />
          <el-table-column prop="tactic" label="战术" width="120" />
          <el-table-column prop="description" label="描述" show-overflow-tooltip />
        </el-table>
      </el-tab-pane>

      <!-- 同步管理 -->
      <el-tab-pane label="🔄 同步管理" name="sync">
        <div class="sync-panel">
          <div class="sync-status">
            <div class="sync-card">
              <div class="sc-label">自动同步</div>
              <div class="sc-value" :class="storageStatus.auto_sync?.enabled ? 'on' : 'off'">
                {{ storageStatus.auto_sync?.enabled ? '✅ 已启用' : '⏸️ 已禁用' }}
              </div>
              <div class="sc-sub" v-if="storageStatus.auto_sync?.enabled">
                每天 {{ storageStatus.auto_sync?.hour }}:00 执行
              </div>
            </div>
            <div class="sync-card">
              <div class="sc-label">存储后端</div>
              <div class="sc-value">{{ storageStatus.backend }}</div>
              <div class="sc-sub" v-if="storageStatus.path">{{ storageStatus.path }}</div>
            </div>
            <div class="sync-card">
              <div class="sc-label">已导出</div>
              <div class="sc-value">
                CVE: {{ storageStatus.files?.cve_exports || 0 }} |
                ATT&CK: {{ storageStatus.files?.attack_exports || 0 }}
              </div>
            </div>
          </div>
          <div class="sync-actions">
            <el-button type="primary" @click="runSync" :loading="syncing" :disabled="!isAdmin">
              🔄 立即同步 (增量)
            </el-button>
            <el-button type="warning" @click="runFullSync" :loading="fullSyncing" :disabled="!isAdmin">
              📦 全量同步
            </el-button>
          </div>
          <div v-if="syncResult" class="sync-result" :class="syncResult.error ? 'error' : 'success'">
            {{ syncResult.message || JSON.stringify(syncResult.stats) }}
          </div>
        </div>
      </el-tab-pane>

      <!-- 存储配置 -->
      <el-tab-pane label="💾 存储配置" name="storage">
        <div class="storage-panel" v-if="isAdmin">
          <el-form :model="storageForm" label-position="top" class="storage-form">
            <!-- 存储后端选择 -->
            <el-form-item label="存储后端">
              <el-radio-group v-model="storageForm.backend" @change="onBackendChange">
                <el-radio value="local">📁 本地文件系统</el-radio>
                <el-radio value="s3">☁️ AWS S3</el-radio>
                <el-radio value="minio">🪣 MinIO</el-radio>
              </el-radio-group>
            </el-form-item>

            <!-- 本地路径 -->
            <el-form-item v-if="storageForm.backend === 'local'" label="存储路径">
              <el-input v-model="storageForm.local_path" placeholder="/data/security-kb">
                <template #prepend>/home/cyborg/security-expert-system/backend/</template>
              </el-input>
              <div class="form-hint">相对路径相对于 backend 目录，绝对路径直接使用。默认: ./knowledge_data</div>
            </el-form-item>

            <!-- S3/MinIO 配置 -->
            <template v-if="storageForm.backend !== 'local'">
              <el-row :gutter="16">
                <el-col :span="16">
                  <el-form-item label="Endpoint">
                    <el-input v-model="storageForm.s3_endpoint"
                              :placeholder="storageForm.backend === 's3' ? 's3.amazonaws.com' : '192.168.1.100:9000'" />
                  </el-form-item>
                </el-col>
                <el-col :span="8">
                  <el-form-item label="桶名">
                    <el-input v-model="storageForm.s3_bucket" placeholder="security-kb" />
                  </el-form-item>
                </el-col>
              </el-row>
              <el-row :gutter="16">
                <el-col :span="12">
                  <el-form-item label="Access Key">
                    <el-input v-model="storageForm.s3_access_key" placeholder="AKIA..." />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item label="Secret Key">
                    <el-input v-model="storageForm.s3_secret_key" type="password" show-password placeholder="••••" />
                  </el-form-item>
                </el-col>
              </el-row>
              <el-form-item label="Region">
                <el-input v-model="storageForm.s3_region" placeholder="us-east-1" />
              </el-form-item>
            </template>

            <!-- 同步设置 -->
            <el-divider />
            <el-form-item label="自动同步">
              <el-switch v-model="storageForm.auto_sync_enabled" active-text="启用" inactive-text="禁用" />
            </el-form-item>
            <el-form-item v-if="storageForm.auto_sync_enabled" label="同步时间 (每天)">
              <el-select v-model="storageForm.auto_sync_hour">
                <el-option v-for="h in 24" :key="h-1" :label="`${h-1}:00`" :value="h-1" />
              </el-select>
            </el-form-item>

            <el-form-item>
              <el-button type="primary" @click="saveStorage" :loading="savingStorage">
                💾 保存配置
              </el-button>
              <el-button @click="loadStorageStatus">🔄 重新加载</el-button>
            </el-form-item>
          </el-form>

          <!-- 存储状态预览 -->
          <div v-if="storageStatus.backend" class="storage-status">
            <h4>📊 当前状态</h4>
            <div class="status-grid">
              <div class="status-item">
                <span class="si-label">后端</span>
                <span class="si-value">{{ storageStatus.backend }}</span>
              </div>
              <div class="status-item" v-if="storageStatus.path">
                <span class="si-label">路径</span>
                <code class="si-value">{{ storageStatus.path }}</code>
              </div>
              <div class="status-item" v-if="storageStatus.endpoint">
                <span class="si-label">Endpoint</span>
                <span class="si-value">{{ storageStatus.endpoint }}</span>
              </div>
              <div class="status-item" v-if="storageStatus.bucket">
                <span class="si-label">Bucket</span>
                <span class="si-value">{{ storageStatus.bucket }}</span>
              </div>
              <div class="status-item">
                <span class="si-label">自动同步</span>
                <span class="si-value" :class="storageStatus.auto_sync?.enabled ? 'on' : 'off'">
                  {{ storageStatus.auto_sync?.enabled ? '✅ 每天 ' + storageStatus.auto_sync?.hour + ':00' : '⏸️ 禁用' }}
                </span>
              </div>
              <div class="status-item">
                <span class="si-label">导出文件</span>
                <span class="si-value">CVE: {{ storageStatus.files?.cve_exports || 0 }} | ATT&CK: {{ storageStatus.files?.attack_exports || 0 }}</span>
              </div>
            </div>
          </div>
        </div>
        <div v-else class="no-permission">
          ⚠️ 仅管理员可修改存储配置
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../api/index.js'

const tab = ref('cve')
const cves = ref([])
const techniques = ref([])
const cveKeyword = ref('')
const cveSeverity = ref('')

// 同步
const syncing = ref(false)
const fullSyncing = ref(false)
const syncResult = ref(null)

// 权限
const userRole = computed(() => (JSON.parse(localStorage.getItem('user') || '{}')).role || 'viewer')
const isAdmin = computed(() => userRole.value === 'admin')

// 存储
const storageStatus = ref({})
const savingStorage = ref(false)
const storageForm = ref({
  backend: 'local', local_path: './knowledge_data',
  s3_endpoint: '', s3_bucket: 'security-kb',
  s3_access_key: '', s3_secret_key: '', s3_region: 'us-east-1',
  auto_sync_enabled: true, auto_sync_hour: 3,
})

onMounted(async () => {
  await Promise.all([loadCVEs(), loadTechniques(), loadStorageStatus()])
})

function onBackendChange(val) {
  if (val === 's3' && !storageForm.value.s3_endpoint) storageForm.value.s3_endpoint = 's3.amazonaws.com'
  if (val === 'minio' && !storageForm.value.s3_endpoint) storageForm.value.s3_endpoint = 'localhost:9000'
}

// ===== CVE =====
async function loadCVEs() {
  const params = { limit: 200 }
  if (cveKeyword.value) params.keyword = cveKeyword.value
  if (cveSeverity.value) params.severity = cveSeverity.value
  const res = await api.get('/knowledge/cves', { params })
  cves.value = res.data || []
}

// ===== ATT&CK =====
async function loadTechniques() {
  const res = await api.get('/knowledge/attck')
  techniques.value = res.data || []
}

// ===== 同步 =====
async function runSync() {
  syncing.value = true; syncResult.value = null
  try {
    const res = await api.post('/knowledge/sync/run', { full_sync: false })
    syncResult.value = { message: '✅ 增量同步完成: ' + JSON.stringify(res.stats) }
  } catch(e) {
    syncResult.value = { error: true, message: '❌ ' + (e.response?.data?.detail || e.message) }
  } finally { syncing.value = false }
}

async function runFullSync() {
  fullSyncing.value = true; syncResult.value = null
  try {
    const res = await api.post('/knowledge/sync/run', { full_sync: true })
    syncResult.value = { message: '✅ 全量同步完成: ' + JSON.stringify(res.stats) }
  } catch(e) {
    syncResult.value = { error: true, message: '❌ ' + (e.response?.data?.detail || e.message) }
  } finally { fullSyncing.value = false }
}

// ===== 存储 =====
async function loadStorageStatus() {
  try {
    const res = await api.get('/knowledge/storage/status')
    storageStatus.value = res
    // 同步到表单
    storageForm.value.backend = res.backend === 'LocalStorage' ? 'local' : res.backend === 'S3Storage' ? 's3' : 'local'
    storageForm.value.auto_sync_enabled = res.auto_sync?.enabled ?? true
    storageForm.value.auto_sync_hour = res.auto_sync?.hour ?? 3
  } catch(e) { console.error(e) }
}

async function saveStorage() {
  savingStorage.value = true
  try {
    const res = await api.post('/knowledge/storage/config', storageForm.value)
    if (res.status === 'ok') {
      ElMessage.success('存储配置已更新')
    } else {
      ElMessage.warning('配置已保存但验证失败: ' + res.status)
    }
    await loadStorageStatus()
  } catch(e) {
    ElMessage.error(e.response?.data?.detail || '保存失败')
  } finally {
    savingStorage.value = false
  }
}
</script>

<style scoped>
.page-title { font-size: 22px; color: #fff; margin-bottom: 16px; }
.filters { display: flex; gap: 8px; margin-bottom: 12px; }

/* 同步面板 */
.sync-panel { max-width: 800px; }
.sync-status { display: flex; gap: 16px; margin-bottom: 20px; }
.sync-card {
  flex: 1; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 10px; padding: 16px;
}
.sc-label { font-size: 12px; color: rgba(255,255,255,0.4); margin-bottom: 6px; }
.sc-value { font-size: 15px; font-weight: 600; }
.sc-value.on { color: #67c23a; }
.sc-value.off { color: #909399; }
.sc-sub { font-size: 12px; color: rgba(255,255,255,0.35); margin-top: 4px; }
.sync-actions { display: flex; gap: 10px; margin-bottom: 16px; }
.sync-result {
  padding: 12px 16px; border-radius: 8px; font-size: 13px; word-break: break-all;
}
.sync-result.success { background: rgba(103,194,58,0.08); color: #67c23a; border: 1px solid rgba(103,194,58,0.2); }
.sync-result.error { background: rgba(245,108,108,0.08); color: #f56c6c; border: 1px solid rgba(245,108,108,0.2); }

/* 存储表单 */
.storage-panel { max-width: 750px; }
.storage-form { }
.form-hint { font-size: 11px; color: rgba(255,255,255,0.3); margin-top: 4px; }

.storage-status {
  margin-top: 24px; padding: 20px;
  background: rgba(255,255,255,0.02); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 10px;
}
.storage-status h4 { font-size: 14px; color: rgba(255,255,255,0.7); margin-bottom: 12px; }
.status-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.status-item { display: flex; flex-direction: column; gap: 4px; }
.si-label { font-size: 11px; color: rgba(255,255,255,0.35); }
.si-value { font-size: 13px; }
.si-value.on { color: #67c23a; }
.si-value.off { color: #909399; }
code.si-value {
  background: rgba(255,255,255,0.04); padding: 2px 8px; border-radius: 4px;
  font-size: 12px; word-break: break-all;
}

.no-permission {
  padding: 60px; text-align: center; color: rgba(255,255,255,0.3); font-size: 15px;
}
</style>
