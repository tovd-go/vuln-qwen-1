import client from './client'

export const tenantsApi = {
  list: () => client.get('/tenants'),
  create: (data: any) => client.post('/tenants', data),
  listUsers: () => client.get('/admin/users'),
}
