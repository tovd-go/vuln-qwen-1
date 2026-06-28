import client from './client'

export const assetsApi = {
  list: (params?: any) => client.get('/assets', { params }),
  get: (id: string) => client.get('/assets/' + id),
  create: (data: any) => client.post('/assets', data),
  update: (id: string, data: any) => client.put('/assets/' + id, data),
  delete: (id: string) => client.delete('/assets/' + id),
  stats: () => client.get('/assets/stats'),
  discoverSubdomains: (domain: string) => client.post('/assets/discover/subdomains', { domain }),
  fingerprint: (targets: string[]) => client.post('/assets/fingerprint', { targets }),
}
