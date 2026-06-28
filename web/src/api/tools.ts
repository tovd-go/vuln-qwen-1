import client from './client'

export const toolsApi = {
  list: () => client.get('/tools'),
  get: (id: string) => client.get('/tools/' + id),
  create: (data: any) => client.post('/tools', data),
  update: (id: string, data: any) => client.put('/tools/' + id, data),
  delete: (id: string) => client.delete('/tools/' + id),
}
