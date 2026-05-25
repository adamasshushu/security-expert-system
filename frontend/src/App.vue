<template>
  <router-view v-if="$route.path === '/login'" />
  <div v-else class="app-layout">
    <aside class="sidebar">
      <div class="logo">
        <span class="logo-icon">🛡️</span>
        <span class="logo-text">安全专家系统</span>
      </div>
      <nav>
        <router-link to="/" class="nav-item">
          <span class="nav-icon">📊</span> 监控大屏
        </router-link>
        <router-link to="/topology" class="nav-item">
          <span class="nav-icon">🗺️</span> 网络拓扑
        </router-link>
        <router-link to="/alerts" class="nav-item">
          <span class="nav-icon">🔔</span> 告警中心
          <el-badge :value="alertCount" v-if="alertCount" style="margin-left:auto" />
        </router-link>
        <router-link to="/expert" class="nav-item">
          <span class="nav-icon">🧠</span> 专家分析
        </router-link>
        <router-link to="/devices" class="nav-item">
          <span class="nav-icon">🖥️</span> 设备管理
        </router-link>
        <router-link to="/policies" class="nav-item">
          <span class="nav-icon">🔐</span> 安全策略
        </router-link>
        <router-link to="/playbooks" class="nav-item">
          <span class="nav-icon">📋</span> 应急预案
        </router-link>
        <router-link to="/ai" class="nav-item">
          <span class="nav-icon">🤖</span> AI 模型
        </router-link>
        <router-link to="/hosts" class="nav-item">
          <span class="nav-icon">💻</span> 主机安全
        </router-link>
        <router-link to="/knowledge" class="nav-item">
          <span class="nav-icon">📚</span> 知识库
        </router-link>
      </nav>
      <div class="sidebar-footer">
        <span class="user-info">{{ user?.real_name || 'Admin' }}</span>
        <el-button text size="small" @click="logout" style="color:rgba(255,255,255,0.6)">退出</el-button>
      </div>
    </aside>
    <main class="main-content">
      <router-view />
    </main>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import api from './api/index.js'

const router = useRouter()
const user = ref(JSON.parse(localStorage.getItem('user') || 'null'))
const alertCount = ref(0)

onMounted(async () => {
  if (!localStorage.getItem('token')) return router.push('/login')
  try {
    const res = await api.get('/alerts?status=open&page_size=1')
    alertCount.value = res.total || 0
  } catch(e) {}
})

function logout() {
  localStorage.clear()
  router.push('/login')
}
</script>

<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  background: #0a0e27;
  color: #e0e0e0;
}
.app-layout { display: flex; min-height: 100vh; }
.sidebar {
  width: 220px;
  background: rgba(10, 14, 39, 0.9);
  border-right: 1px solid rgba(255,255,255,0.08);
  display: flex;
  flex-direction: column;
  backdrop-filter: blur(10px);
}
.logo {
  padding: 24px 20px 20px;
  display: flex;
  align-items: center;
  gap: 10px;
  border-bottom: 1px solid rgba(255,255,255,0.06);
}
.logo-icon { font-size: 28px; }
.logo-text { font-size: 16px; font-weight: 600; color: #fff; }
nav { flex: 1; padding: 12px 0; }
.nav-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 20px;
  color: rgba(255,255,255,0.65);
  text-decoration: none;
  font-size: 14px;
  transition: all 0.2s;
  border-left: 3px solid transparent;
}
.nav-item:hover, .nav-item.router-link-active {
  color: #409EFF;
  background: rgba(64,158,255,0.08);
  border-left-color: #409EFF;
}
.nav-icon { font-size: 18px; width: 24px; text-align: center; }
.sidebar-footer {
  padding: 16px 20px;
  border-top: 1px solid rgba(255,255,255,0.06);
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 13px;
}
.user-info { color: rgba(255,255,255,0.7); }
.main-content {
  flex: 1;
  padding: 24px;
  overflow-y: auto;
  max-height: 100vh;
}
</style>
