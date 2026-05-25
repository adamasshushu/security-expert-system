import { createRouter, createWebHistory } from 'vue-router'

const routes = [
  { path: '/', name: 'Dashboard', component: () => import('../views/Dashboard.vue') },
  { path: '/topology', name: 'Topology', component: () => import('../views/Topology.vue') },
  { path: '/alerts', name: 'Alerts', component: () => import('../views/Alerts.vue') },
  { path: '/expert', name: 'ExpertAnalysis', component: () => import('../views/ExpertAnalysis.vue') },
  { path: '/devices', name: 'Devices', component: () => import('../views/Devices.vue') },
  { path: '/policies', name: 'Policies', component: () => import('../views/Policies.vue') },
  { path: '/playbooks', name: 'Playbooks', component: () => import('../views/Playbooks.vue') },
  { path: '/ai', name: 'AIModels', component: () => import('../views/AIModels.vue') },
  { path: '/hosts', name: 'Hosts', component: () => import('../views/Hosts.vue') },
  { path: '/knowledge', name: 'Knowledge', component: () => import('../views/Knowledge.vue') },
  { path: '/login', name: 'Login', component: () => import('../views/Login.vue') },
]

export default createRouter({ history: createWebHistory(), routes })
