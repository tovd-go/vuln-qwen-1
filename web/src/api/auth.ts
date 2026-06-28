import client from './client'

export const authApi = {
  login: (username: string, password: string) => client.post('/auth/login', { username, password }),
  register: (data: any) => client.post('/auth/register', data),
  listTenants: () => client.get('/auth/tenants'),
}
