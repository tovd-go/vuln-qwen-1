import client from './client'

export interface DiffSummary {
  new_count: number
  resolved_count: number
  unchanged_count: number
  baseline_total: number
  compare_total: number
}

export interface DiffResult {
  new: any[]
  resolved: any[]
  unchanged: any[]
  summary: DiffSummary
}

export const diffApi = {
  compare(baseline: string, compare: string) {
    return client.get<DiffResult>('/scans/diff', {
      params: { baseline, compare }
    })
  }
}
