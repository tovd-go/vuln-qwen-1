import client from './client'

export const observerApi = {
  getStatus: () => client.get('/observer/status'),
}
