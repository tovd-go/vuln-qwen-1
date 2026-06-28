import client from './client'

export const reportsApi = {
  listProjectReports: (projectId: string) => client.get('/projects/' + projectId + '/reports'),
  getToolReport: (projectId: string, tool: string) => client.get('/projects/' + projectId + '/reports/' + tool, { responseType: 'text' }),
  getTaskReport: (taskId: string) => client.get('/tasks/' + taskId + '/report', { responseType: 'text' }),
  getRawReport: (projectId: string, tool: string, filename: string) => client.get('/projects/' + projectId + '/reports/' + tool + '/raw/' + filename, { responseType: 'text' }),
  downloadReports: async (projectId: string) => {
    const res = await client.get('/projects/' + projectId + '/reports/download', { responseType: 'blob' })
    return res
  },
}
