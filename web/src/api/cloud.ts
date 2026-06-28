import client from './client'

export const cloudApi = {
  listInstances: () => client.get('/cloud/instances'),
  launchWorker: (data: any) => client.post('/cloud/instances', data),
  terminateInstance: (id: string) => client.delete('/cloud/instances/' + id),
  batchExec: (data: any) => client.post('/cloud/exec', data),
  getExecResult: (id: string) => client.get('/cloud/exec/' + id),
  getConfig: () => client.get('/cloud/config'),
  updateConfig: (data: any) => client.put('/cloud/config', data),
  destroyWorker: (id: string) => client.delete('/cloud/workers/' + id),
  destroyWorkersBatch: (ids: string[]) => client.post('/cloud/workers/destroy-batch', { instance_ids: ids }),
  listRegions: () => client.get('/cloud/regions'),
  listZones: (region: string, instanceType?: string) =>
    client.get('/cloud/zones', { params: { region, instance_type: instanceType || '' } }),
  listInstanceTypes: (region: string, zone?: string) =>
    client.get('/cloud/instance-types', { params: { region, zone: zone || '' } }),
  listImages: (region: string) =>
    client.get('/cloud/images', { params: { region } }),
  listVPCs: (region: string) =>
    client.get('/cloud/vpcs', { params: { region } }),
  listSubnets: (region: string, vpcId?: string) =>
    client.get('/cloud/subnets', { params: { region, vpc_id: vpcId || '' } }),
}
