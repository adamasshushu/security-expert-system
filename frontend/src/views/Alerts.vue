<template>
  <div>
    <h1 class="page-title">🔔 告警中心</h1>
    <div class="filters">
      <el-select v-model="severityFilter" placeholder="严重度" clearable size="small" style="width:120px">
        <el-option label="严重" value="critical" /><el-option label="高危" value="high" />
        <el-option label="警告" value="warning" /><el-option label="信息" value="info" />
      </el-select>
      <el-select v-model="statusFilter" placeholder="状态" clearable size="small" style="width:120px">
        <el-option label="活跃" value="open" /><el-option label="已确认" value="acknowledged" />
        <el-option label="已解决" value="resolved" />
      </el-select>
      <el-button size="small" @click="loadAlerts">刷新</el-button>
      <el-button size="small" type="warning" @click="acknowledgeSelected" :disabled="!selected.length">确认选中</el-button>
    </div>
    <el-table :data="alerts" style="width:100%" @selection-change="s=>selected=s" row-key="id"
              :header-cell-style="{background:'rgba(255,255,255,0.03)',color:'rgba(255,255,255,0.7)'}"
              :cell-style="{background:'transparent',color:'rgba(255,255,255,0.8)'}">
      <el-table-column type="selection" width="40" />
      <el-table-column prop="id" label="ID" width="60" />
      <el-table-column label="级别" width="70">
        <template #default="{row}">
          <el-tag :type="row.severity==='critical'?'danger':row.severity==='high'?'warning':'info'" size="small">
            {{ {critical:'严重',high:'高危',warning:'警告',info:'信息'}[row.severity] }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="title" label="标题" min-width="200" />
      <el-table-column prop="device_id" label="设备" width="80" />
      <el-table-column prop="attack_stage" label="攻击阶段" width="120">
        <template #default="{row}">{{ row.attack_stage || '-' }}</template>
      </el-table-column>
      <el-table-column prop="status" label="状态" width="80">
        <template #default="{row}">{{ {open:'活跃',acknowledged:'已确认',resolved:'已解决'}[row.status] }}</template>
      </el-table-column>
      <el-table-column prop="triggered_at" label="时间" width="160">
        <template #default="{row}">{{ new Date(row.triggered_at).toLocaleString() }}</template>
      </el-table-column>
      <el-table-column label="操作" width="120">
        <template #default="{row}">
          <el-button size="small" @click="acknowledge(row.id)" v-if="row.status==='open'">确认</el-button>
          <el-button size="small" type="success" @click="resolve(row.id)" v-if="row.status!=='resolved'">解决</el-button>
        </template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import api from '../api/index.js'
const alerts = ref([])
const selected = ref([])
const severityFilter = ref('')
const statusFilter = ref('open')

onMounted(() => loadAlerts())
async function loadAlerts() {
  const params = {}
  if (severityFilter.value) params.severity = severityFilter.value
  if (statusFilter.value) params.status = statusFilter.value
  const res = await api.get('/alerts', { params })
  alerts.value = res.data || []
}

async function acknowledge(id) {
  await api.post(`/alerts/${id}/acknowledge`)
  loadAlerts()
}
async function acknowledgeSelected() {
  for (const s of selected.value) await api.post(`/alerts/${s.id}/acknowledge`)
  loadAlerts()
}
async function resolve(id) {
  await api.post(`/alerts/${id}/resolve`)
  loadAlerts()
}
</script>

<style scoped>
.page-title { font-size: 22px; color: #fff; margin-bottom: 16px; }
.filters { display: flex; gap: 8px; margin-bottom: 16px; }
</style>
