import client from './client'

export const scansApi = {
  list: (params?: any) => client.get('/scans', { params }),
  get: (id: string) => client.get('/scans/' + id),
  create: (data: any) => client.post('/scans', data),
  cancel: (id: string) => client.post('/scans/' + id + '/cancel'),
  delete: (id: string) => client.delete('/scans/' + id),
  deleteAll: (params?: any) => client.delete('/scans', { params }),
  batch: (data: any) => client.post('/scans/batch', data),
  smart: (data: any) => client.post('/scans/smart', data),
}

// Alias for backwards compatibility
export const scanApi = scansApi
