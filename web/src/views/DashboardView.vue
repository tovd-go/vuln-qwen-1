<template>
  <div v-loading="loading">
    <div class="stat-cards">
      <div class="stat-card">
        <div class="label">{{ t('total_assets') }}</div>
        <div class="value">{{ stats.assets?.total || 0 }}</div>
      </div>
      <div class="stat-card red">
        <div class="label">{{ t('critical') }} / {{ t('high') }}</div>
        <div class="value">{{ vulnStats?.by_severity?.critical || 0 }} / {{ vulnStats?.by_severity?.high || 0 }}</div>
      </div>
      <div class="stat-card orange">
        <div class="label">{{ t('pending_tasks') }}</div>
        <div class="value">{{ stats.tasks?.pending_tasks || 0 }}</div>
      </div>
      <div class="stat-card green">
        <div class="label">{{ t('online_workers') }}</div>
        <div class="value">{{ stats.tasks?.online_workers || 0 }}</div>
      </div>
    </div>

    <el-row :gutter="20">
      <el-col :span="12">
        <el-card shadow="never" style="background:#1e293b;border-color:#334155">
          <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('severity_dist') }}</span></template>
          <div v-for="(count, sev) in vulnStats?.by_severity || {}" :key="sev" style="display:flex;align-items:center;margin-bottom:8px">
            <span :class="'sev-' + sev" style="width:70px;font-size:13px;font-weight:600">{{ sev }}</span>
            <el-progress :percentage="totalVulns ? Math.round((count as number) / totalVulns * 100) : 0" :stroke-width="16" :color="sevColor(sev as string)" style="flex:1" />
            <span style="margin-left:8px;color:#94a3b8;font-size:13px">{{ count }}</span>
          </div>
          <div v-if="!totalVulns" style="color:#64748b;text-align:center;padding:20px">{{ t('no_data') }}</div>
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="never" style="background:#1e293b;border-color:#334155">
          <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('recent_scans') }}</span></template>
          <el-table :data="recentScans" size="small" style="width:100%" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
            <el-table-column prop="name" :label="t('th_name')">
              <template #default="{ row }">
                <span style="cursor:pointer;color:#3b82f6" @click="router.push('/scans')">{{ (row.name || '').substring(0, 30) }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="status" :label="t('th_status')" width="100">
              <template #default="{ row }">
                <el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="tool_name" :label="t('th_tool')" width="90">
              <template #default="{ row }"><span class="tool-badge">{{ row.tool_name || '-' }}</span></template>
            </el-table-column>
            <el-table-column prop="created_at" :label="t('th_created')" width="80">
              <template #default="{ row }">{{ timeAgo(row.created_at) }}</template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { dashboardApi } from '@/api/dashboard'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo, statusBadge } from '@/utils'

const router = useRouter()
const { t } = useI18n()
const loading = ref(true)
const stats = ref<any>({})
const vulnStats = ref<any>({})
const recentScans = ref<any[]>([])

const totalVulns = computed(() => {
  const s = vulnStats.value?.by_severity || {}
  return Object.values(s).reduce((a: number, b: any) => a + (b as number), 0)
})

function statusType(s: string) { return statusBadge(s).type }
function sevColor(s: string) {
  const m: Record<string, string> = { critical: '#ef4444', high: '#f59e0b', medium: '#3b82f6', low: '#10b981', info: '#6b7280' }
  return m[s] || '#6b7280'
}

async function load() {
  loading.value = true
  try {
    const [s, v, r] = await Promise.all([
      dashboardApi.getStats(),
      dashboardApi.getVulnStats(),
      dashboardApi.getRecentScans(5),
    ])
    stats.value = s || {}
    vulnStats.value = v || {}
    recentScans.value = (r as any)?.data || []
  } finally {
    loading.value = false
  }
}

onMounted(load)
useAutoRefresh(load)
</script>
