<template>
  <div class="devices-page">
    <div class="page-header">
      <h1 class="page-title">🖥️ 设备管理</h1>
      <div class="header-actions">
        <el-input v-model="searchKeyword" placeholder="搜索设备名称/IP..." size="small"
                  style="width:220px" clearable @input="filterDevices" />
        <el-select v-model="filterType" placeholder="设备类型" size="small" style="width:150px"
                   clearable @change="filterDevices">
          <el-option label="全部" value="" />
          <el-option label="H3C 交换机" value="h3c_switch" />
          <el-option label="H3C 防火墙" value="h3c_firewall" />
          <el-option label="H3C 路由器" value="h3c_router" />
          <el-option label="深信服防火墙" value="sangfor_firewall" />
          <el-option label="海康摄像头" value="hikvision_camera" />
          <el-option label="海康 NVR" value="hikvision_nvr" />
          <el-option label="服务器" value="server" />
        </el-select>
        <el-button type="primary" @click="showAddDialog" :disabled="!canManage">
          ➕ 添加设备
        </el-button>
      </div>
    </div>

    <!-- 设备表格 -->
    <el-table :data="filteredDevices" style="width:100%" row-key="id" @row-click="showDetail"
              :header-cell-style="{background:'rgba(255,255,255,0.03)',color:'rgba(255,255,255,0.7)'}"
              :cell-style="{background:'transparent',color:'rgba(255,255,255,0.8)'}"
              :row-style="{cursor:'pointer'}">
      <el-table-column prop="id" label="ID" width="50" />
      <el-table-column prop="name" label="名称" min-width="160">
        <template #default="{row}">
          <span style="color:#409EFF;cursor:pointer">{{ row.name }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="ip_address" label="IP" width="140">
        <template #default="{row}">
          <code style="background:rgba(255,255,255,0.05);padding:2px 6px;border-radius:4px;font-size:12px">
            {{ row.ip_address }}
          </code>
        </template>
      </el-table-column>
      <el-table-column prop="device_type" label="类型" width="140">
        <template #default="{row}">
          <el-tag size="small" :type="typeColor(row.device_type)">{{ typeLabel(row.device_type) }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="vendor" label="厂商" width="90" />
      <el-table-column prop="model" label="型号" width="120" />
      <el-table-column label="状态" width="80">
        <template #default="{row}">
          <span class="status-dot" :class="row.status"></span>
          {{ row.status === 'online' ? '在线' : row.status === 'offline' ? '离线' : '未知' }}
        </template>
      </el-table-column>
      <el-table-column label="重要度" width="80">
        <template #default="{row}">{{ '⭐'.repeat(row.importance || 1) }}</template>
      </el-table-column>
      <el-table-column label="最后在线" width="160">
        <template #default="{row}">{{ formatTime(row.last_seen) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="80" fixed="right">
        <template #default="{row}">
          <el-popconfirm title="确认删除该设备？" @confirm="deleteDevice(row.id)"
                         v-if="isAdmin">
            <template #reference>
              <el-button type="danger" size="small" text>🗑️</el-button>
            </template>
          </el-popconfirm>
          <span v-else style="color:rgba(255,255,255,0.2)">—</span>
        </template>
      </el-table-column>
    </el-table>

    <div class="table-footer">
      <span class="total-hint">共 {{ devices.length }} 台设备，显示 {{ filteredDevices.length }} 台</span>
    </div>

    <!-- 添加对话框 -->
    <el-dialog v-model="addVisible" title="添加网络设备" width="560px" @closed="resetForm">
      <el-form :model="form" label-position="top" ref="formRef">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="设备名称 *">
              <el-input v-model="form.name" placeholder="core-switch-01" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="IP 地址 *">
              <el-input v-model="form.ip_address" placeholder="192.168.1.1" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="设备类型 *">
              <el-select v-model="form.device_type" style="width:100%">
                <el-option label="H3C 交换机" value="h3c_switch" />
                <el-option label="H3C 防火墙" value="h3c_firewall" />
                <el-option label="H3C 路由器" value="h3c_router" />
                <el-option label="深信服防火墙" value="sangfor_firewall" />
                <el-option label="海康摄像头" value="hikvision_camera" />
                <el-option label="海康 NVR" value="hikvision_nvr" />
                <el-option label="服务器" value="server" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="厂商">
              <el-input v-model="form.vendor" placeholder="h3c/sangfor/hikvision" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="型号">
              <el-input v-model="form.model" placeholder="S5560-30C-EI" />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="位置">
              <el-input v-model="form.location" placeholder="A栋3楼机房" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item label="重要度">
              <el-rate v-model="form.importance" :max="5" show-score />
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item label="SNMP Community">
              <el-input v-model="form.snmp_community" placeholder="public" />
            </el-form-item>
          </el-col>
        </el-row>
      </el-form>
      <template #footer>
        <el-button @click="addVisible = false">取消</el-button>
        <el-button type="primary" @click="addDevice" :loading="adding">确认添加</el-button>
      </template>
    </el-dialog>

    <!-- 详情对话框 -->
    <el-dialog v-model="detailVisible" :title="selectedDevice?.name" width="600px">
      <div v-if="selectedDevice" class="device-detail">
        <div class="detail-grid">
          <div class="detail-item">
            <span class="dl">IP 地址</span>
            <code>{{ selectedDevice.ip_address }}</code>
          </div>
          <div class="detail-item">
            <span class="dl">MAC 地址</span>
            <span>{{ selectedDevice.mac || '—' }}</span>
          </div>
          <div class="detail-item">
            <span class="dl">设备类型</span>
            <el-tag size="small">{{ typeLabel(selectedDevice.device_type) }}</el-tag>
          </div>
          <div class="detail-item">
            <span class="dl">厂商/型号</span>
            <span>{{ selectedDevice.vendor || '—' }} / {{ selectedDevice.model || '—' }}</span>
          </div>
          <div class="detail-item">
            <span class="dl">固件版本</span>
            <span>{{ selectedDevice.firmware || '—' }}</span>
          </div>
          <div class="detail-item">
            <span class="dl">位置</span>
            <span>{{ selectedDevice.location || '—' }}</span>
          </div>
        </div>
        <div v-if="selectedDevice.interfaces?.length" style="margin-top:16px">
          <h4>接口列表</h4>
          <el-table :data="selectedDevice.interfaces" size="small" style="margin-top:8px">
            <el-table-column prop="name" label="接口" width="120" />
            <el-table-column prop="status" label="状态" width="80" />
            <el-table-column prop="ip" label="IP" width="140" />
            <el-table-column label="入流量" width="100">
              <template #default="{row}">{{ formatBps(row.in_bps) }}</template>
            </el-table-column>
            <el-table-column label="出流量" width="100">
              <template #default="{row}">{{ formatBps(row.out_bps) }}</template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../api/index.js'

const devices = ref([])
const searchKeyword = ref('')
const filterType = ref('')
const addVisible = ref(false)
const detailVisible = ref(false)
const selectedDevice = ref(null)
const adding = ref(false)

const form = ref({
  name: '', ip_address: '', device_type: 'server',
  vendor: '', model: '', location: '', importance: 3,
  snmp_community: 'public',
})

// 权限
const userRole = computed(() => {
  const u = JSON.parse(localStorage.getItem('user') || '{}')
  return u.role || 'viewer'
})
const canManage = computed(() => ['admin', 'operator'].includes(userRole.value))
const isAdmin = computed(() => userRole.value === 'admin')

// 过滤
const filteredDevices = computed(() => {
  let list = devices.value
  if (filterType.value) list = list.filter(d => d.device_type === filterType.value)
  if (searchKeyword.value) {
    const kw = searchKeyword.value.toLowerCase()
    list = list.filter(d =>
      d.name.toLowerCase().includes(kw) ||
      d.ip_address.includes(kw)
    )
  }
  return list
})

onMounted(loadDevices)

async function loadDevices() {
  try {
    const res = await api.get('/devices?page_size=200')
    devices.value = res.data || []
  } catch(e) { console.error(e) }
}

function showAddDialog() {
  resetForm()
  addVisible.value = true
}

function resetForm() {
  form.value = {
    name: '', ip_address: '', device_type: 'server',
    vendor: '', model: '', location: '', importance: 3,
    snmp_community: 'public',
  }
}

async function addDevice() {
  if (!form.value.name || !form.value.ip_address || !form.value.device_type) {
    return ElMessage.warning('请填写设备名称、IP 和类型')
  }
  adding.value = true
  try {
    await api.post('/devices', form.value)
    ElMessage.success('设备已添加')
    addVisible.value = false
    await loadDevices()
  } catch(e) {
    ElMessage.error(e.response?.data?.detail || '添加失败')
  } finally {
    adding.value = false
  }
}

async function deleteDevice(id) {
  try {
    await api.delete(`/devices/${id}`)
    ElMessage.success('设备已删除')
    await loadDevices()
  } catch(e) {
    ElMessage.error(e.response?.data?.detail || '删除失败')
  }
}

async function showDetail(row) {
  try {
    const res = await api.get(`/devices/${row.id}`)
    selectedDevice.value = res
    detailVisible.value = true
  } catch(e) {
    ElMessage.error('获取详情失败')
  }
}

function filterDevices() {}  // 计算属性自动处理

function typeLabel(t) {
  const m = {
    h3c_switch: 'H3C 交换机', h3c_firewall: 'H3C 防火墙', h3c_router: 'H3C 路由器',
    sangfor_firewall: '深信服防火墙', hikvision_camera: '海康摄像头', hikvision_nvr: '海康 NVR',
    server: '服务器', router: '路由器', switch: '交换机', firewall: '防火墙',
  }
  return m[t] || t
}

function typeColor(t) {
  if (t?.includes('firewall')) return 'danger'
  if (t?.includes('camera')) return 'warning'
  if (t?.includes('switch')) return ''
  if (t?.includes('router')) return 'success'
  return 'info'
}

function formatTime(t) {
  if (!t) return '—'
  try { return new Date(t).toLocaleString('zh-CN') } catch { return t }
}

function formatBps(bps) {
  if (!bps) return '0'
  if (bps > 1e9) return (bps/1e9).toFixed(1) + ' Gbps'
  if (bps > 1e6) return (bps/1e6).toFixed(1) + ' Mbps'
  if (bps > 1e3) return (bps/1e3).toFixed(1) + ' Kbps'
  return bps + ' bps'
}
</script>

<style scoped>
.devices-page { max-width: 1400px; }
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
.page-title { font-size: 22px; color: #fff; margin: 0; }
.header-actions { display: flex; gap: 10px; align-items: center; }

.status-dot {
  display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 5px;
}
.status-dot.online { background: #67c23a; box-shadow: 0 0 4px #67c23a; }
.status-dot.offline { background: #909399; }
.status-dot.unknown { background: rgba(255,255,255,0.2); }

.table-footer { margin-top: 12px; text-align: right; }
.total-hint { font-size: 12px; color: rgba(255,255,255,0.3); }

/* detail */
.device-detail { }
.detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.detail-item { display: flex; flex-direction: column; gap: 4px; }
.detail-item .dl { font-size: 11px; color: rgba(255,255,255,0.35); text-transform: uppercase; }
.detail-item code {
  background: rgba(255,255,255,0.05); padding: 2px 6px; border-radius: 4px; font-size: 13px;
  color: #409EFF;
}
.detail-item span { font-size: 14px; }
</style>
