import client from './client'

export const dashboardApi = {
  getStats: () => client.get('/dashboard/stats'),
  getVulnStats: () => client.get('/vulnerabilities/stats'),
  getRecentScans: (limit = 5) => client.get('/scans', { params: { limit } }),
}
