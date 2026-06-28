import axios from 'axios'
import { useAuthStore } from '@/stores/auth'
import router from '@/router'

const client = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' }
})

client.interceptors.request.use((config) => {
  const token = localStorage.getItem('vuln_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

client.interceptors.response.use(
  (response) => {
    if (response.status === 204) return null
    return response.data
  },
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('vuln_token')
      localStorage.removeItem('vuln_user')
      const auth = useAuthStore()
      auth.$reset()
      router.push('/login')
    }
    const msg = error.response?.data?.error || error.message || 'Request failed'
    return Promise.reject(new Error(msg))
  }
)

export default client
