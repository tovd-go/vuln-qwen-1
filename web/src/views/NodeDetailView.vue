<template>
  <div v-loading="loading">
    <div style="margin-bottom:16px">
      <el-button @click="router.push('/nodes')" link>&larr; {{ t('back_to_nodes') }}</el-button>
    </div>

    <template v-if="node">
      <!-- Top Stats -->
      <div class="stat-cards">
        <div class="stat-card"><div class="label">{{ t('th_name') }}</div><div class="value" style="font-size:18px">{{ node.name }}</div></div>
        <div class="stat-card"><div class="label">{{ t('th_status') }}</div><div class="value"><el-tag :type="statusType(node.status)">{{ node.status }}</el-tag></div></div>
        <div class="stat-card"><div class="label">{{ t('th_ip') }}</div><div class="value" style="font-size:16px">{{ node.ip_address || '-' }}</div></div>
        <div class="stat-card"><div class="label">{{ t('uptime') }}</div><div class="value" style="font-size:16px">{{ formatUptime(stats.uptime_seconds) }}</div></div>
      </div>

      <el-row :gutter="20">
        <!-- Node Info + Resource -->
        <el-col :span="12">
          <el-card shadow="never" style="background:#1e293b;border-color:#334155">
            <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('node_info') }}</span></template>
            <div class="detail-grid">
              <dt>ID</dt><dd>{{ node.id }}</dd>
              <dt>{{ t('th_os') }}</dt><dd>{{ node.os_version || '-' }}</dd>
              <dt>{{ t('th_tool') }}</dt><dd>
                <span v-for="tg in (node.available_tools || [])" :key="tg" class="tool-badge" style="margin-right:4px">{{ tg }}</span>
                <span v-if="!(node.available_tools || []).length">-</span>
              </dd>
              <dt>{{ t('registered_at') }}</dt><dd>{{ timeAgo(node.registered_at) }}</dd>
              <dt>{{ t('last_seen') }}</dt><dd>{{ timeAgo(node.last_heartbeat) }}</dd>
              <dt>{{ t('disk_usage') }}</dt><dd>{{ (node.disk_usage || 0).toFixed(1) }}%</dd>
            </div>
          </el-card>

          <!-- Resource Usage -->
          <el-card shadow="never" style="background:#1e293b;border-color:#334155;margin-top:16px">
            <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('resource_usage') }}</span></template>
            <div style="display:flex;flex-direction:column;gap:16px">
              <div>
                <div style="display:flex;justify-content:space-between;color:#94a3b8;font-size:12px;margin-bottom:4px">
                  <span>CPU</span><span>{{ (node.cpu_usage || 0).toFixed(1) }}%</span>
                </div>
                <el-progress :percentage="Math.round(node.cpu_usage || 0)" :stroke-width="10" :color="usageColor(node.cpu_usage)" />
              </div>
              <div>
                <div style="display:flex;justify-content:space-between;color:#94a3b8;font-size:12px;margin-bottom:4px">
                  <span>{{ t('th_memory') }}</span><span>{{ (node.memory_usage || 0).toFixed(1) }}%</span>
                </div>
                <el-progress :percentage="Math.round(node.memory_usage || 0)" :stroke-width="10" :color="usageColor(node.memory_usage)" />
              </div>
              <div>
                <div style="display:flex;justify-content:space-between;color:#94a3b8;font-size:12px;margin-bottom:4px">
                  <span>{{ t('th_disk') }}</span><span>{{ (node.disk_usage || 0).toFixed(1) }}%</span>
                </div>
                <el-progress :percentage="Math.round(node.disk_usage || 0)" :stroke-width="10" :color="usageColor(node.disk_usage)" />
              </div>
              <div style="display:flex;justify-content:space-between;color:#94a3b8;font-size:12px">
                <span>{{ t('th_running') }}</span><span>{{ node.running_tasks || 0 }} / {{ node.max_concurrent || 0 }}</span>
              </div>
            </div>
          </el-card>
        </el-col>

        <!-- Task Stats + Controls -->
        <el-col :span="12">
          <el-card shadow="never" style="background:#1e293b;border-color:#334155">
            <template #header>
              <div style="display:flex;justify-content:space-between;align-items:center">
                <span style="color:#e2e8f0;font-size:14px">{{ t('task_stats') }}</span>
                <div v-if="auth.isAdmin" style="display:flex;gap:6px">
                  <el-button size="small" @click="handleControl('drain')">{{ t('drain_node') }}</el-button>
                  <el-button size="small" @click="handleControl('offline')">{{ t('force_offline') }}</el-button>
                  <el-button size="small" @click="handleControl('clear_tasks')">{{ t('clear_tasks') }}</el-button>
                  <el-button type="danger" size="small" @click="handleDelete">{{ t('delete_node') }}</el-button>
                </div>
              </div>
            </template>
            <div class="stat-cards" style="grid-template-columns:repeat(2,1fr)">
              <div class="stat-card"><div class="label">{{ t('tasks_created', { n: stats.tasks_total || 0 }) }}</div><div class="value">{{ stats.tasks_total || 0 }}</div></div>
              <div class="stat-card green"><div class="label">{{ t('th_completed') }}</div><div class="value">{{ stats.completed || 0 }}</div></div>
              <div class="stat-card blue"><div class="label">{{ t('th_running') }}</div><div class="value">{{ stats.running || 0 }}</div></div>
              <div class="stat-card red"><div class="label">{{ t('th_failed') }}</div><div class="value">{{ stats.failed || 0 }}</div></div>
            </div>
          </el-card>

          <!-- Completed Tasks -->
          <el-card v-if="completedTasks.length" shadow="never" style="background:#1e293b;border-color:#334155;margin-top:16px">
            <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('completed_tasks') }} ({{ stats.completed || 0 }})</span></template>
            <el-table :data="completedTasks" size="small" max-height="200" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
              <el-table-column prop="name" :label="t('task_name')" show-overflow-tooltip />
              <el-table-column prop="tool_name" :label="t('task_tool')" width="80" />
              <el-table-column :label="t('task_targets')" show-overflow-tooltip><template #default="{row}">{{ (row.targets||[]).join(', ') }}</template></el-table-column>
            </el-table>
          </el-card>

          <!-- Failed Tasks -->
          <el-card v-if="failedTasks.length" shadow="never" style="background:#1e293b;border-color:#334155;margin-top:16px">
            <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('failed_tasks') }} ({{ stats.failed || 0 }})</span></template>
            <el-table :data="failedTasks" size="small" max-height="200" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
              <el-table-column prop="name" :label="t('task_name')" show-overflow-tooltip />
              <el-table-column prop="tool_name" :label="t('task_tool')" width="80" />
              <el-table-column prop="error_message" :label="t('error')" show-overflow-tooltip />
            </el-table>
          </el-card>
        </el-col>
      </el-row>

      <!-- Running Tasks -->
      <el-card shadow="never" style="margin-top:20px;background:#1e293b;border-color:#334155" v-if="runningTasks.length">
        <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('running_tasks') }}</span></template>
        <el-table :data="runningTasks" size="small" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
          <el-table-column prop="name" :label="t('task_name')" show-overflow-tooltip />
          <el-table-column prop="tool_name" :label="t('task_tool')" width="100" />
          <el-table-column prop="status" :label="t('task_status')" width="100"><template #default="{row}"><el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag></template></el-table-column>
          <el-table-column :label="t('task_targets')" show-overflow-tooltip><template #default="{row}">{{ (row.targets||[]).join(', ') }}</template></el-table-column>
        </el-table>
      </el-card>
    </template>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { nodesApi } from '@/api/nodes'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo, statusBadge } from '@/utils'
import { ElMessage, ElMessageBox } from 'element-plus'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(true)
const node = ref<any>(null)
const stats = ref<any>({})
const runningTasks = ref<any[]>([])
const completedTasks = ref<any[]>([])
const failedTasks = ref<any[]>([])

function statusType(s: string) { return statusBadge(s).type }
function usageColor(v: number) {
  if (v > 80) return '#ef4444'
  if (v > 50) return '#f59e0b'
  return '#10b981'
}

function formatUptime(seconds?: number): string {
  if (!seconds || seconds <= 0) return '-'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m`
}

async function load() {
  try {
    const res: any = await nodesApi.get(route.params.id as string)
    node.value = res.node
    stats.value = res.stats || {}
    runningTasks.value = res.running_tasks || []
    completedTasks.value = res.completed_tasks || []
    failedTasks.value = res.failed_tasks || []
  } catch { router.push('/nodes') }
  finally { loading.value = false }
}

const confirmMap: Record<string, string> = {
  drain: 'drain_confirm',
  offline: 'offline_confirm',
  clear_tasks: 'clear_tasks_confirm',
}
const successMap: Record<string, string> = {
  drain: 'node_draining',
  offline: 'node_offline',
  clear_tasks: 'tasks_cleared',
}

async function handleControl(action: string) {
  try {
    await ElMessageBox.confirm(t(confirmMap[action] || 'drain_confirm'), { type: 'warning' })
    await nodesApi.control(route.params.id as string, action)
    ElMessage.success(t(successMap[action] || 'node_draining'))
    load()
  } catch {}
}

async function handleDelete() {
  try {
    await ElMessageBox.confirm(t('delete_node_confirm'), { type: 'warning' })
    await nodesApi.delete(route.params.id as string)
    ElMessage.success(t('node_deleted'))
    router.push('/nodes')
  } catch {}
}

onMounted(load)
useAutoRefresh(load)
</script>
