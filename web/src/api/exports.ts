import client from './client'

export const exportsApi = {
  create: (resourceType: string, format = 'csv') => client.post('/exports', { resource_type: resourceType, format }),
  downloadUrl: (filePath: string) => {
    const name = filePath.split('/').pop()
    return '/api/v1/exports/' + encodeURIComponent(name!) + '/download?path=' + encodeURIComponent(filePath)
  },
}
