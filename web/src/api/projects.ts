import client from './client'

export const projectsApi = {
  list: (params?: any) => client.get('/projects', { params }),
  create: (data: any) => client.post('/projects', data),
  update: (id: string, data: any) => client.put('/projects/' + id, data),
  delete: (id: string) => client.delete('/projects/' + id),
}
