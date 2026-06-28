import client from './client'

export const vulnsApi = {
  list: (params?: any) => client.get('/vulnerabilities', { params }),
  get: (id: string) => client.get('/vulnerabilities/' + id),
  updateStatus: (id: string, status: string) => client.put('/vulnerabilities/' + id + '/status', { status }),
  delete: (id: string) => client.delete('/vulnerabilities/' + id),
  stats: () => client.get('/vulnerabilities/stats'),
}
