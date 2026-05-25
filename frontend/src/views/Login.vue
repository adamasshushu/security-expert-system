<template>
  <div class="login-page">
    <div class="login-card">
      <h1>🛡️ 安全专家系统</h1>
      <p class="subtitle">Enterprise Security Expert System</p>
      <el-input v-model="username" placeholder="用户名" prefix-icon="User" size="large" />
      <el-input v-model="password" type="password" placeholder="密码" show-password prefix-icon="Lock" size="large" />
      <el-button type="primary" size="large" @click="login" :loading="loading" style="width:100%;margin-top:20px">
        登 录
      </el-button>
      <div v-if="error" class="error">{{ error }}</div>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import api from '../api/index.js'

const router = useRouter()
const username = ref('admin')
const password = ref('admin123')
const loading = ref(false)
const error = ref('')

async function login() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.post('/auth/login', { username: username.value, password: password.value })
    localStorage.setItem('token', res.access_token)
    localStorage.setItem('user', JSON.stringify(res.user))
    router.push('/')
  } catch (e) {
    error.value = e.response?.data?.detail || '登录失败'
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(135deg, #0a0e27 0%, #1a1a3e 50%, #0d1b2a 100%);
}
.login-card {
  background: rgba(255,255,255,0.05);
  backdrop-filter: blur(20px);
  border: 1px solid rgba(255,255,255,0.1);
  border-radius: 16px;
  padding: 40px;
  width: 400px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.login-card h1 { color: #fff; text-align: center; margin: 0; font-size: 24px; }
.subtitle { color: rgba(255,255,255,0.5); text-align: center; font-size: 13px; }
.error { color: #f56c6c; text-align: center; font-size: 13px; }
</style>
