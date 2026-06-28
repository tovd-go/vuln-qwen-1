import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('@/views/LoginView.vue'), meta: { auth: false } },
    { path: '/register', name: 'register', component: () => import('@/views/RegisterView.vue'), meta: { auth: false } },
    { path: '/', name: 'dashboard', component: () => import('@/views/DashboardView.vue') },
    { path: '/assets', name: 'assets', component: () => import('@/views/AssetsView.vue') },
    { path: '/scans', name: 'scans', component: () => import('@/views/ScansView.vue') },
    { path: '/scans/diff', name: 'scan-diff', component: () => import('@/views/ScanDiffView.vue') },
    { path: '/vulns', name: 'vulns', component: () => import('@/views/VulnsView.vue') },
    { path: '/tools', name: 'tools', component: () => import('@/views/ToolsView.vue') },
    { path: '/nodes', name: 'nodes', component: () => import('@/views/NodesView.vue') },
    { path: '/nodes/:id', name: 'node-detail', component: () => import('@/views/NodeDetailView.vue') },
    { path: '/cloud', name: 'cloud', component: () => import('@/views/CloudView.vue') },
    { path: '/projects', name: 'projects', component: () => import('@/views/ProjectsView.vue') },
    { path: '/projects/:id/reports', name: 'project-reports', component: () => import('@/views/ReportView.vue') },
    { path: '/observer', name: 'observer', component: () => import('@/views/ObserverView.vue') },
    { path: '/tenants', name: 'tenants', component: () => import('@/views/TenantsView.vue'), meta: { role: 'super_admin' } },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

router.beforeEach((to, _from, next) => {
  const auth = useAuthStore()
  const authenticated = !!localStorage.getItem('vuln_token')
  if (to.meta.auth === false) {
    if (authenticated) return next('/')
    return next()
  }
  if (!authenticated) return next('/login')
  if (to.meta.role) {
    const user = JSON.parse(localStorage.getItem('vuln_user') || '{}')
    if (user.role !== to.meta.role) return next('/')
  }
  next()
})

export default router
