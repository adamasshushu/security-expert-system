<template>
  <div class="ai-page">
    <h1 class="page-title">🤖 AI 模型中心</h1>

    <el-tabs v-model="activeTab" type="border-card" class="ai-tabs">
      <!-- ============ Tab 1: 本地模型 ============ -->
      <el-tab-pane label="🖥️ 本地模型" name="local">
        <div class="tab-content">
          <!-- Ollama 状态 -->
          <div class="status-bar">
            <span class="status-dot" :class="ollamaStatus"></span>
            <span>Ollama 服务: {{ ollamaStatus === 'online' ? '运行中' : '未连接' }}</span>
            <el-button v-if="ollamaStatus !== 'online'" type="primary" size="small" @click="installOllama">
              📥 一键安装 Ollama
            </el-button>
          </div>

          <!-- 已安装模型列表 -->
          <div class="section">
            <h4>📦 已安装模型</h4>
            <div v-if="ollamaModels.length" class="model-grid">
              <div v-for="m in ollamaModels" :key="m.name" class="model-card"
                   :class="{ active: currentConfig.provider === 'ollama' && currentConfig.model === m.name }">
                <div class="model-name">{{ m.name }}</div>
                <div class="model-meta">
                  <span>{{ formatSize(m.size) }}</span>
                  <span v-if="m.family">{{ m.family }}</span>
                </div>
                <el-button size="small" type="primary"
                           @click="useLocalModel(m.name)"
                           :disabled="currentConfig.model === m.name">
                  {{ currentConfig.model === m.name ? '当前使用' : '选用' }}
                </el-button>
              </div>
            </div>
            <div v-else-if="ollamaStatus === 'online'" class="empty-hint">
              暂无模型，请在下方拉取
            </div>
          </div>

          <!-- 拉取模型 -->
          <div class="section">
            <h4>⬇️ 拉取新模型</h4>
            <div class="pull-row">
              <el-select v-model="pullModel" filterable allow-create placeholder="选择或输入模型名" style="flex:1">
                <el-option-group label="推荐模型">
                  <el-option label="Qwen2.5 7B (推荐)" value="qwen2.5:7b" />
                  <el-option label="Qwen2.5 14B" value="qwen2.5:14b" />
                  <el-option label="Qwen2.5 32B" value="qwen2.5:32b" />
                  <el-option label="DeepSeek-R1 7B" value="deepseek-r1:7b" />
                  <el-option label="DeepSeek-R1 14B" value="deepseek-r1:14b" />
                </el-option-group>
                <el-option-group label="轻量模型">
                  <el-option label="Qwen2.5 1.5B" value="qwen2.5:1.5b" />
                  <el-option label="Qwen2.5 3B" value="qwen2.5:3b" />
                  <el-option label="Llama 3.2 3B" value="llama3.2:3b" />
                </el-option-group>
              </el-select>
              <el-button type="primary" @click="pullModelAction" :loading="pulling">
                {{ pulling ? `拉取中... ${pullProgress}%` : '拉取模型' }}
              </el-button>
            </div>
            <div v-if="pullResult" class="pull-result" :class="pullResult.status">
              {{ pullResult.message }}
            </div>
          </div>
        </div>
      </el-tab-pane>

      <!-- ============ Tab 2: 云端 API ============ -->
      <el-tab-pane label="☁️ 云端 API" name="cloud">
        <div class="tab-content">
          <el-form :model="cloudConfig" label-position="top" class="cloud-form">
            <el-form-item label="API 类型">
              <el-radio-group v-model="cloudConfig.preset">
                <el-radio value="deepseek">DeepSeek</el-radio>
                <el-radio value="openai">OpenAI</el-radio>
                <el-radio value="glm">智谱 GLM</el-radio>
                <el-radio value="qwen">通义千问</el-radio>
                <el-radio value="custom">自定义</el-radio>
              </el-radio-group>
            </el-form-item>

            <el-form-item label="API 地址">
              <el-input v-model="cloudConfig.base_url" placeholder="https://api.deepseek.com/v1" />
            </el-form-item>

            <el-form-item label="API Key">
              <el-input v-model="cloudConfig.api_key" type="password" show-password
                        placeholder="sk-..." />
            </el-form-item>

            <el-form-item label="模型名称">
              <el-input v-model="cloudConfig.model" placeholder="deepseek-chat" />
            </el-form-item>

            <el-form-item>
              <el-button type="primary" @click="saveCloudConfig" :loading="savingCloud">
                💾 保存并连接
              </el-button>
              <el-button @click="testCloudConnection" :loading="testingCloud">
                🔌 测试连接
              </el-button>
            </el-form-item>
          </el-form>

          <div v-if="testResult" class="test-result" :class="testResult.ok ? 'success' : 'error'">
            {{ testResult.message }}
          </div>
        </div>
      </el-tab-pane>

      <!-- ============ Tab 3: AI 安全分析 ============ -->
      <el-tab-pane label="💬 AI 安全分析" name="chat">
        <div class="tab-content">
          <!-- 快捷分析 -->
          <div class="quick-actions">
            <el-button @click="analyzeOverview" :loading="analyzing" size="small">
              📊 全局态势分析
            </el-button>
            <span class="quick-hint" v-if="!currentConfig.model">⚠️ 请先在「本地模型」或「云端API」中配置模型</span>
          </div>

          <!-- 对话区域 -->
          <div class="chat-container">
            <div class="chat-messages" ref="chatBox">
              <div v-if="!chatHistory.length" class="chat-empty">
                <div class="chat-empty-icon">🤖</div>
                <p>AI 安全助手已就绪</p>
                <p class="sub">可以对告警、漏洞、威胁情报进行智能分析</p>
                <div class="quick-questions">
                  <el-button v-for="q in quickQuestions" :key="q" size="small" text
                             @click="sendMessage(q)">{{ q }}</el-button>
                </div>
              </div>
              <div v-for="(msg, i) in chatHistory" :key="i" class="chat-msg" :class="msg.role">
                <div class="msg-avatar">{{ msg.role === 'user' ? '👤' : '🤖' }}</div>
                <div class="msg-content">
                  <div class="msg-text" v-html="renderMarkdown(msg.content)"></div>
                  <div class="msg-meta" v-if="msg.usage">
                    {{ msg.usage.prompt_tokens + msg.usage.completion_tokens }} tokens
                  </div>
                </div>
              </div>
              <div v-if="chatting" class="chat-msg assistant">
                <div class="msg-avatar">🤖</div>
                <div class="msg-content">
                  <div class="typing-indicator"><span></span><span></span><span></span></div>
                </div>
              </div>
            </div>
            <div class="chat-input">
              <el-input v-model="chatInput" type="textarea" :rows="2"
                        placeholder="输入安全分析问题..."
                        @keydown.enter.exact="sendMessage()"
                        :disabled="chatting" />
              <el-button type="primary" @click="sendMessage()"
                         :loading="chatting" :disabled="!chatInput.trim() || !currentConfig.model">
                发送
              </el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, onMounted, nextTick, watch } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../api/index.js'

const activeTab = ref('local')

// ========== Ollama 本地模型 ==========
const ollamaStatus = ref('offline')
const ollamaModels = ref([])
const pullModel = ref('qwen2.5:7b')
const pulling = ref(false)
const pullProgress = ref(0)
const pullResult = ref(null)

// ========== 当前配置 ==========
const currentConfig = ref({ provider: 'ollama', base_url: '', model: '', has_api_key: false })

// ========== 云端配置 ==========
const cloudConfig = ref({
  preset: 'deepseek',
  base_url: 'https://api.deepseek.com/v1',
  api_key: '',
  model: 'deepseek-chat',
})
const savingCloud = ref(false)
const testingCloud = ref(false)
const testResult = ref(null)

// ========== AI 对话 ==========
const chatInput = ref('')
const chatHistory = ref([])
const chatting = ref(false)
const analyzing = ref(false)
const chatBox = ref(null)
const quickQuestions = [
  '分析当前网络中的主要安全威胁',
  '最近24小时有哪些高危事件？',
  '如何加固 Linux 服务器防止暴力破解？',
  'CVE-2024-6387 漏洞影响及修复建议',
]

// ========== 预设切换 ==========
watch(() => cloudConfig.value.preset, (val) => {
  const presets = {
    deepseek: { base_url: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
    openai:   { base_url: 'https://api.openai.com/v1',   model: 'gpt-4o' },
    glm:      { base_url: 'https://open.bigmodel.cn/api/paas/v4', model: 'glm-4-flash' },
    qwen:     { base_url: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus' },
    custom:   { base_url: '', model: '' },
  }
  const p = presets[val] || presets.custom
  cloudConfig.value.base_url = p.base_url
  cloudConfig.value.model = p.model
})

// ========== 初始化 ==========
onMounted(async () => {
  await refreshModels()
})

async function refreshModels() {
  try {
    const res = await api.get('/ai/models')
    ollamaStatus.value = res.ollama_status
    ollamaModels.value = res.ollama_models || []
    currentConfig.value = res.current
  } catch(e) {
    console.error(e)
  }
}

// ========== 安装 Ollama ==========
async function installOllama() {
  ElMessage.info('请通过终端安装: curl -fsSL https://ollama.com/install.sh | sh')
}

// ========== 选用本地模型 ==========
async function useLocalModel(modelName) {
  try {
    await api.post('/ai/config', {
      provider: 'ollama',
      base_url: 'http://localhost:11434',
      model: modelName,
    })
    ElMessage.success(`已切换至本地模型: ${modelName}`)
    await refreshModels()
  } catch(e) {
    ElMessage.error(e.response?.data?.detail || '切换失败')
  }
}

// ========== 拉取模型 ==========
async function pullModelAction() {
  if (!pullModel.value) return ElMessage.warning('请输入模型名')
  pulling.value = true
  pullProgress.value = 0
  pullResult.value = null

  // 模拟进度（因为流式不易在前端处理）
  const timer = setInterval(() => {
    if (pullProgress.value < 95) pullProgress.value += Math.random() * 5
  }, 2000)

  try {
    const res = await api.post('/ai/models/pull', { model_name: pullModel.value })
    clearInterval(timer)
    pullProgress.value = 100
    pullResult.value = { status: 'success', message: `模型 ${pullModel.value} 拉取完成!` }
    await refreshModels()
  } catch(e) {
    clearInterval(timer)
    pullResult.value = { status: 'error', message: e.response?.data?.detail || '拉取失败' }
  } finally {
    pulling.value = false
  }
}

// ========== 云端配置 ==========
async function saveCloudConfig() {
  if (!cloudConfig.value.base_url || !cloudConfig.value.model) {
    return ElMessage.warning('请填写 API 地址和模型名')
  }
  savingCloud.value = true
  try {
    await api.post('/ai/config', {
      provider: 'cloud',
      base_url: cloudConfig.value.base_url,
      model: cloudConfig.value.model,
      api_key: cloudConfig.value.api_key,
    })
    ElMessage.success('云端配置已保存')
    await refreshModels()
  } catch(e) {
    ElMessage.error(e.response?.data?.detail || '保存失败')
  } finally {
    savingCloud.value = false
  }
}

async function testCloudConnection() {
  testingCloud.value = true
  testResult.value = null
  try {
    // 先保存临时配置再测试
    await saveCloudConfig()
    const res = await api.post('/ai/chat', { message: '你好，请回复"连接成功"', max_tokens: 20 })
    testResult.value = { ok: true, message: `✅ 连接成功! 模型: ${res.model}` }
  } catch(e) {
    testResult.value = { ok: false, message: `❌ 连接失败: ${e.response?.data?.detail || e.message}` }
  } finally {
    testingCloud.value = false
  }
}

// ========== AI 对话 ==========
async function sendMessage(text) {
  const msg = text || chatInput.value.trim()
  if (!msg || chatting.value || !currentConfig.value.model) return

  chatHistory.value.push({ role: 'user', content: msg })
  chatInput.value = ''
  chatting.value = true

  await nextTick()
  scrollToBottom()

  try {
    const res = await api.post('/ai/chat', { message: msg })
    chatHistory.value.push({
      role: 'assistant',
      content: res.content,
      usage: res.usage,
    })
  } catch(e) {
    chatHistory.value.push({
      role: 'assistant',
      content: `❌ 调用失败: ${e.response?.data?.detail || e.message}`,
    })
  } finally {
    chatting.value = false
    await nextTick()
    scrollToBottom()
  }
}

async function analyzeOverview() {
  analyzing.value = true
  chatHistory.value.push({ role: 'user', content: '请分析当前全局安全态势' })
  try {
    const res = await api.post('/ai/analyze', { context_type: 'overview' })
    chatHistory.value.push({ role: 'assistant', content: res.content, usage: res.usage })
  } catch(e) {
    chatHistory.value.push({
      role: 'assistant',
      content: `❌ 分析失败: ${e.response?.data?.detail || e.message}`,
    })
  } finally {
    analyzing.value = false
    await nextTick()
    scrollToBottom()
  }
}

function scrollToBottom() {
  if (chatBox.value) {
    chatBox.value.scrollTop = chatBox.value.scrollHeight
  }
}

// ========== 工具 ==========
function formatSize(bytes) {
  if (!bytes) return 'N/A'
  const gb = bytes / 1e9
  return gb >= 1 ? `${gb.toFixed(1)} GB` : `${(bytes/1e6).toFixed(0)} MB`
}

function renderMarkdown(text) {
  if (!text) return ''
  return text
    .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*(.*?)\*/g, '<em>$1</em>')
    .replace(/`(.*?)`/g, '<code>$1</code>')
    .replace(/\n/g, '<br>')
}
</script>

<style scoped>
.ai-page { max-width: 1200px; }
.page-title { font-size: 22px; color: #fff; margin-bottom: 20px; }
.ai-tabs { background: transparent; border: none; }
.tab-content { padding: 16px 0; }
.section { margin-bottom: 24px; }
.section h4 { font-size: 15px; color: rgba(255,255,255,0.8); margin-bottom: 12px; }

/* 状态栏 */
.status-bar {
  display: flex; align-items: center; gap: 10px;
  padding: 12px 16px; background: rgba(255,255,255,0.03);
  border: 1px solid rgba(255,255,255,0.06); border-radius: 8px;
  margin-bottom: 20px; font-size: 14px; color: rgba(255,255,255,0.7);
}
.status-dot { width: 10px; height: 10px; border-radius: 50%; }
.status-dot.online { background: #67c23a; box-shadow: 0 0 6px #67c23a; }
.status-dot.offline { background: #909399; }

/* 模型网格 */
.model-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 12px; }
.model-card {
  background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);
  border-radius: 10px; padding: 16px; display: flex; flex-direction: column; gap: 8px;
}
.model-card.active { border-color: #409EFF; background: rgba(64,158,255,0.08); }
.model-name { font-size: 14px; font-weight: 600; color: rgba(255,255,255,0.9); font-family: monospace; }
.model-meta { font-size: 12px; color: rgba(255,255,255,0.4); display: flex; gap: 12px; }

/* 拉取 */
.pull-row { display: flex; gap: 12px; }
.pull-result { margin-top: 12px; padding: 10px 16px; border-radius: 8px; font-size: 13px; }
.pull-result.success { background: rgba(103,194,58,0.1); color: #67c23a; border: 1px solid rgba(103,194,58,0.2); }
.pull-result.error { background: rgba(245,108,108,0.1); color: #f56c6c; border: 1px solid rgba(245,108,108,0.2); }

/* 云端表单 */
.cloud-form { max-width: 560px; }
.test-result { margin-top: 12px; padding: 10px 16px; border-radius: 8px; font-size: 13px; }
.test-result.success { background: rgba(103,194,58,0.1); color: #67c23a; border: 1px solid rgba(103,194,58,0.2); }
.test-result.error { background: rgba(245,108,108,0.1); color: #f56c6c; border: 1px solid rgba(245,108,108,0.2); }

/* 快捷分析 */
.quick-actions { display: flex; gap: 10px; align-items: center; margin-bottom: 16px; }
.quick-hint { font-size: 13px; color: #e6a23c; }

/* 聊天 */
.chat-container {
  border: 1px solid rgba(255,255,255,0.08); border-radius: 12px;
  background: rgba(255,255,255,0.02); overflow: hidden;
}
.chat-messages {
  height: 450px; overflow-y: auto; padding: 20px;
}
.chat-empty { text-align: center; padding: 60px 20px; }
.chat-empty-icon { font-size: 56px; margin-bottom: 12px; }
.chat-empty p { color: rgba(255,255,255,0.5); font-size: 14px; margin-bottom: 8px; }
.chat-empty .sub { font-size: 12px; color: rgba(255,255,255,0.3); }
.quick-questions { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; margin-top: 16px; }
.chat-msg { display: flex; gap: 12px; margin-bottom: 20px; }
.chat-msg.user { flex-direction: row-reverse; }
.msg-avatar { font-size: 24px; flex-shrink: 0; }
.msg-content { max-width: 75%; }
.chat-msg.user .msg-content { text-align: right; }
.msg-text {
  padding: 10px 16px; border-radius: 12px; font-size: 14px; line-height: 1.65;
  color: rgba(255,255,255,0.85); word-break: break-word;
}
.chat-msg.user .msg-text { background: rgba(64,158,255,0.2); }
.chat-msg.assistant .msg-text { background: rgba(255,255,255,0.06); }
.msg-text :deep(strong) { color: #409EFF; }
.msg-text :deep(code) {
  background: rgba(0,0,0,0.3); padding: 2px 6px; border-radius: 4px;
  font-size: 12px; font-family: monospace;
}
.msg-meta { font-size: 11px; color: rgba(255,255,255,0.25); margin-top: 4px; padding-left: 4px; }
.chat-msg.user .msg-meta { padding-right: 4px; }

/* 输入区 */
.chat-input {
  display: flex; gap: 10px; padding: 16px 20px;
  border-top: 1px solid rgba(255,255,255,0.06);
  background: rgba(0,0,0,0.15);
}

/* 打字动画 */
.typing-indicator { display: flex; gap: 5px; padding: 12px 0; }
.typing-indicator span {
  width: 8px; height: 8px; border-radius: 50%; background: rgba(255,255,255,0.3);
  animation: bounce 1.4s infinite ease-in-out both;
}
.typing-indicator span:nth-child(1) { animation-delay: -0.32s; }
.typing-indicator span:nth-child(2) { animation-delay: -0.16s; }
@keyframes bounce {
  0%, 80%, 100% { transform: scale(0); }
  40% { transform: scale(1); }
}

/* empty */
.empty-hint { text-align: center; padding: 24px; color: rgba(255,255,255,0.25); font-size: 13px; }
</style>
