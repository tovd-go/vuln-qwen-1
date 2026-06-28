import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import client from '@/api/client'

interface User {
  user_id: string
  username: string
  role: string
  tenant_id: string
  tenant_name: string
}

export const useAuthStore = defineStore('auth', () => {
  const token = ref<string>(localStorage.getItem('vuln_token') || '')
  const user = ref<User | null>(null)

  const isAuthenticated = computed(() => !!token.value)
  const isAdmin = computed(() => ['super_admin', 'admin'].includes(user.value?.role || ''))
  const isSuperAdmin = computed(() => user.value?.role === 'super_admin')
  const isOperator = computed(() => ['super_admin', 'admin', 'operator'].includes(user.value?.role || ''))

  function init() {
    const saved = localStorage.getItem('vuln_user')
    if (saved) {
      try { user.value = JSON.parse(saved) } catch {}
    }
  }

  async function login(username: string, password: string) {
    const data: any = await client.post('/auth/login', { username, password })
    token.value = data.token
    user.value = { user_id: data.user_id, username: data.username, role: data.role, tenant_id: data.tenant_id, tenant_name: data.tenant_name }
    localStorage.setItem('vuln_token', data.token)
    localStorage.setItem('vuln_user', JSON.stringify(user.value))
  }

  async function register(form: { username: string; email: string; password: string; tenant_id: string }) {
    const data: any = await client.post('/auth/register', form)
    token.value = data.token
    user.value = { user_id: data.user_id, username: data.username, role: data.role, tenant_id: data.tenant_id, tenant_name: data.tenant_name }
    localStorage.setItem('vuln_token', data.token)
    localStorage.setItem('vuln_user', JSON.stringify(user.value))
  }

  function logout() {
    token.value = ''
    user.value = null
    localStorage.removeItem('vuln_token')
    localStorage.removeItem('vuln_user')
  }

  return { token, user, isAuthenticated, isAdmin, isSuperAdmin, isOperator, init, login, register, logout }
})
