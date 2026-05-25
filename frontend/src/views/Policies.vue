<template>
  <div>
    <h1 class="page-title">🔐 安全策略</h1>
    <el-table :data="policies" style="width:100%" row-key="id"
              :header-cell-style="{background:'rgba(255,255,255,0.03)',color:'rgba(255,255,255,0.7)'}"
              :cell-style="{background:'transparent',color:'rgba(255,255,255,0.8)'}">
      <el-table-column prop="name" label="名称" min-width="160" />
      <el-table-column prop="device_id" label="设备" width="70" />
      <el-table-column label="源" min-width="160">
        <template #default="{row}">{{ row.source_ip }}:{{ row.source_port||'*' }}</template>
      </el-table-column>
      <el-table-column label="目标" min-width="160">
        <template #default="{row}">{{ row.destination_ip }}:{{ row.destination_port||'*' }}</template>
      </el-table-column>
      <el-table-column prop="protocol" label="协议" width="60" />
      <el-table-column label="动作" width="70">
        <template #default="{row}">
          <el-tag :type="row.action==='deny'?'danger':'success'" size="small">{{ row.action }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="priority" label="优先级" width="70" />
      <el-table-column label="状态" width="80">
        <template #default="{row}">{{ row.is_applied?'已部署':'待部署' }}</template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import api from '../api/index.js'
const policies = ref([])
onMounted(async () => {
  const res = await api.get('/policies')
  policies.value = res.data || []
})
</script>
<style scoped>
.page-title { font-size: 22px; color: #fff; margin-bottom: 16px; }
</style>
