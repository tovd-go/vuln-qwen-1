import client from './client'

export const nodesApi = {
  list: (params?: any) => client.get('/nodes', { params }),
  stats: () => client.get('/nodes/stats'),
  get: (id: string) => client.get('/nodes/' + id),
  delete: (id: string) => client.delete('/nodes/' + id),
  control: (id: string, action: string) => client.post('/nodes/' + id + '/control', { action }),
  getTasks: (id: string, params?: any) => client.get('/nodes/' + id + '/tasks', { params }),
}
