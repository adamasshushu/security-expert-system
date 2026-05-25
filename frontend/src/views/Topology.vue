<template>
  <div class="topology-page">
    <div class="topo-header">
      <h1 class="page-title">🗺️ 网络拓扑</h1>
      <div class="topo-actions">
        <el-button size="small" @click="fitToScreen">适应屏幕</el-button>
        <el-button size="small" type="primary" @click="loadAttackPaths">
          🎯 显示攻击路径
        </el-button>
        <el-select v-model="selectedDevice" placeholder="选择受攻击设备" size="small" style="width:200px" clearable>
          <el-option v-for="d in devices" :key="d.id" :label="d.name" :value="d.id" />
        </el-select>
      </div>
    </div>

    <div class="topo-container" ref="containerRef">
      <div v-if="loading" class="loading-overlay">加载中...</div>
    </div>

    <!-- 攻击路径图例 -->
    <div v-if="attackPaths.length" class="attack-legend">
      <h4>🔴 攻击路径预测</h4>
      <div v-for="(p, i) in attackPaths" :key="i" class="legend-item">
        <span class="legend-risk" :class="p.risk_level">{{ p.risk_level }}</span>
        <span>{{ p.description }}</span>
        <span class="legend-prob">{{ (p.probability * 100).toFixed(1) }}%</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onBeforeUnmount, nextTick } from 'vue'
import { Graph } from '@antv/x6'
import api from '../api/index.js'

const containerRef = ref(null)
const devices = ref([])
const attackPaths = ref([])
const selectedDevice = ref(null)
const loading = ref(true)
let graph = null

// 设备类型配色
const typeColors = {
  h3c_switch: { fill: '#1a3a5c', stroke: '#2980b9' },
  h3c_firewall: { fill: '#1a3a5c', stroke: '#2980b9' },
  h3c_router: { fill: '#1a3a5c', stroke: '#2980b9' },
  sangfor_firewall: { fill: '#3c1a1a', stroke: '#e74c3c' },
  hikvision_camera: { fill: '#1a3c1a', stroke: '#27ae60' },
  hikvision_nvr: { fill: '#1a3c1a', stroke: '#27ae60' },
  server: { fill: '#2c1a3c', stroke: '#8e44ad' },
}

const typeIcons = {
  h3c_switch: '🔀', h3c_firewall: '🔥', h3c_router: '🌐',
  sangfor_firewall: '🛡️', hikvision_camera: '📷', hikvision_nvr: '🎥',
  server: '🖥️',
}

const statusColors = { online: '#27ae60', offline: '#e74c3c', degraded: '#f39c12', unknown: '#95a5a6' }

onMounted(async () => {
  await loadTopology()
  loading.value = false
})

onBeforeUnmount(() => {
  if (graph) graph.dispose()
})

async function loadTopology() {
  try {
    const res = await api.get('/topology')
    devices.value = res.nodes || []

    await nextTick()
    if (!containerRef.value) return

    graph = new Graph({
      container: containerRef.value,
      width: containerRef.value.clientWidth,
      height: 600,
      background: { color: '#0a0e27' },
      grid: { size: 20, visible: true, args: { color: 'rgba(255,255,255,0.03)' } },
      panning: { enabled: true, modifiers: 'shift' },
      mousewheel: { enabled: true, modifiers: 'ctrl' },
      connecting: { router: 'manhattan', connector: 'rounded' },
    })

    // 绘制节点
    res.nodes.forEach(n => {
      const colors = typeColors[n.type] || { fill: '#2c3e50', stroke: '#7f8c8d' }
      graph.addNode({
        id: String(n.id),
        x: n.x || Math.random() * 800,
        y: n.y || Math.random() * 500,
        width: 160,
        height: 60,
        shape: 'rect',
        attrs: {
          body: {
            fill: colors.fill,
            stroke: colors.stroke,
            strokeWidth: 2,
            rx: 8,
            ry: 8,
            filter: { name: 'dropShadow', args: { dx: 0, dy: 2, blur: 8, color: colors.stroke + '33' } }
          },
          label: {
            text: `${typeIcons[n.type] || '⬡'} ${n.label}`,
            fill: '#e0e0e0',
            fontSize: 12,
            fontWeight: 500,
          },
        },
        data: { ...n }
      })
    })

    // 绘制边
    res.edges.forEach(e => {
      graph.addEdge({
        source: { cell: String(e.source) },
        target: { cell: String(e.target) },
        attrs: {
          line: { stroke: 'rgba(255,255,255,0.15)', strokeWidth: 1.5, targetMarker: null },
        },
        labels: e.source_port ? [{
          attrs: { text: { text: e.source_port, fill: 'rgba(255,255,255,0.3)', fontSize: 10 } },
          position: { distance: 0.3 },
        }] : [],
      })
    })

    graph.centerContent()
  } catch (e) {
    console.error('拓扑加载失败:', e)
  }
}

async function loadAttackPaths() {
  if (!selectedDevice.value) return
  try {
    const res = await api.post('/expert/attack-paths', {
      compromised_device_ids: [selectedDevice.value],
      max_paths: 3,
    })
    attackPaths.value = res.attack_paths || []

    // 高亮攻击路径上的节点
    graph.getNodes().forEach(n => n.setAttrs({ body: { strokeWidth: 2 } }))
    const pathNodeIds = new Set()
    attackPaths.value.forEach(p => p.nodes?.forEach(nid => pathNodeIds.add(String(nid))))

    pathNodeIds.forEach(id => {
      const node = graph.getCellById(id)
      if (node) node.setAttrs({
        body: { stroke: '#e74c3c', strokeWidth: 3 },
      })
    })
  } catch (e) {}
}

function fitToScreen() {
  if (graph) graph.centerContent()
}
</script>

<style scoped>
.topology-page { max-width: 1400px; }
.page-title { font-size: 22px; color: #fff; margin-bottom: 16px; }

.topo-header {
  display: flex; align-items: center; gap: 12px;
  margin-bottom: 16px;
}
.topo-header h1 { flex: 1; margin: 0; }
.topo-actions { display: flex; gap: 8px; align-items: center; }

.topo-container {
  background: rgba(255,255,255,0.02);
  border: 1px solid rgba(255,255,255,0.06);
  border-radius: 12px;
  overflow: hidden;
  position: relative;
  height: 600px;
}
.loading-overlay {
  position: absolute; inset: 0;
  display: flex; align-items: center; justify-content: center;
  background: rgba(10,14,39,0.8); color: rgba(255,255,255,0.5);
  font-size: 16px; z-index: 10;
}

.attack-legend {
  margin-top: 16px;
  padding: 16px;
  background: rgba(245,108,108,0.05);
  border: 1px solid rgba(245,108,108,0.15);
  border-radius: 12px;
}
.attack-legend h4 { color: #f56c6c; margin-bottom: 8px; font-size: 14px; }
.legend-item {
  display: flex; align-items: center; gap: 12px;
  padding: 6px 0; font-size: 13px;
}
.legend-risk {
  font-size: 11px; padding: 1px 6px; border-radius: 3px; text-transform: uppercase;
}
.legend-risk.critical { background: rgba(245,108,108,0.2); color: #f56c6c; }
.legend-risk.high { background: rgba(230,162,60,0.2); color: #e6a23c; }
.legend-risk.medium { background: rgba(64,158,255,0.2); color: #409EFF; }
.legend-prob { color: rgba(255,255,255,0.4); font-size: 12px; margin-left: auto; }
</style>
