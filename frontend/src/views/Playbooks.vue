<template>
  <div>
    <h1 class="page-title">📋 应急预案</h1>
    <div class="playbook-grid">
      <div v-for="pb in playbooks" :key="pb.id" class="playbook-card">
        <div class="pb-header">
          <h3>{{ pb.name }}</h3>
          <el-tag :type="pb.severity_level==='critical'?'danger':'warning'" size="small">{{ pb.severity_level }}</el-tag>
        </div>
        <p class="pb-desc">{{ pb.description }}</p>
        <div class="pb-steps">
          <div v-for="(s,i) in pb.steps" :key="i" class="step">
            <span class="step-num">{{ s.step }}</span>
            <span>{{ s.action }}</span>
          </div>
        </div>
        <div class="pb-meta">
          <span v-if="pb.is_auto_execute">⚡ 自动执行</span>
          <span v-if="pb.approval_required">🔒 需审批</span>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import api from '../api/index.js'
const playbooks = ref([])
onMounted(async () => {
  const res = await api.get('/playbooks')
  playbooks.value = res.data || []
})
</script>

<style scoped>
.page-title { font-size: 22px; color: #fff; margin-bottom: 16px; }
.playbook-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(380px, 1fr)); gap: 16px; }
.playbook-card {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 12px; padding: 20px;
}
.pb-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
.pb-header h3 { font-size: 15px; color: #fff; }
.pb-desc { font-size: 13px; color: rgba(255,255,255,0.5); margin-bottom: 12px; }
.pb-steps { display: flex; flex-direction: column; gap: 6px; }
.step { display: flex; gap: 10px; font-size: 13px; color: rgba(255,255,255,0.7); }
.step-num { color: #409EFF; font-weight: 600; min-width: 20px; }
.pb-meta { margin-top: 12px; display: flex; gap: 12px; font-size: 12px; color: rgba(255,255,255,0.4); }
</style>
