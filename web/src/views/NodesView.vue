<template>
  <div>
    <div class="stat-cards">
      <div class="stat-card"><div class="label">{{ t('total') }}</div><div class="value">{{ nodeStats.Total || 0 }}</div></div>
      <div class="stat-card green"><div class="label">{{ t('online') }}</div><div class="value">{{ nodeStats.Online || 0 }}</div></div>
      <div class="stat-card orange"><div class="label">{{ t('busy') }}</div><div class="value">{{ nodeStats.Busy || 0 }}</div></div>
      <div class="stat-card red"><div class="label">{{ t('offline') }}</div><div class="value">{{ nodeStats.Offline || 0 }}</div></div>
      <div class="stat-card purple"><div class="label">{{ t('capacity') }}</div><div class="value">{{ nodeStats.TotalCapacity || 0 }}</div></div>
    </div>

    <!-- Search & Filter Bar -->
    <div style="display:flex;gap:8px;margin-bottom:12px;align-items:center;flex-wrap:wrap">
      <el-input v-model="searchText" :placeholder="t('search_nodes')" clearable style="width:240px" @input="debounceLoad" />
      <el-select v-model="statusFilter" :placeholder="t('filter_status')" clearable style="width:140px" @change="load">
        <el-option :label="t('all_status')" value="" />
        <el-option label="Online" value="online" />
        <el-option label="Busy" value="busy" />
        <el-option label="Offline" value="offline" />
      </el-select>
      <div style="flex:1" />
      <el-button v-if="selectedIds.length" type="warning" size="small" @click="handleBatchDrain">{{ t('batch_drain') }} ({{ selectedIds.length }})</el-button>
      <el-button v-if="selectedIds.length" type="danger" size="small" @click="handleBatchDelete">{{ t('batch_delete') }} ({{ selectedIds.length }})</el-button>
    </div>

    <el-table ref="tableRef" :data="nodes" v-loading="loading" style="width:100%" @selection-change="onSelectionChange"
      :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}"
      :default-sort="{prop:'last_heartbeat',order:'ascending'}">
      <el-table-column type="selection" width="40" />
      <el-table-column :label="t('th_name')" min-width="150" sortable prop="name">
        <template #default="{ row }">
          <span style="cursor:pointer;color:#3b82f6" @click="router.push('/nodes/' + row.id)">{{ row.name }}</span>
          <div style="font-size:10px;color:#64748b">{{ row.instance_id || '' }}</div>
        </template>
      </el-table-column>
      <el-table-column :label="t('th_status')" width="100" sortable prop="status">
        <template #default="{ row }"><el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="ip_address" :label="t('th_ip')" width="140" />
      <el-table-column prop="os_version" :label="t('th_os')" width="120" show-overflow-tooltip />
      <el-table-column :label="t('th_tool')" min-width="120">
        <template #default="{ row }">
          <span v-for="tg in (row.available_tools || [])" :key="tg" class="tool-badge" style="margin-right:4px">{{ tg }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('th_running')" width="80" sortable prop="running_tasks">
        <template #default="{ row }">{{ row.running_tasks || 0 }} / {{ row.max_concurrent || 0 }}</template>
      </el-table-column>
      <el-table-column prop="completed_tasks" :label="t('th_completed')" width="80" sortable />
      <el-table-column prop="failed_tasks" :label="t('th_failed')" width="70" sortable />
      <el-table-column :label="t('th_cpu')" width="80" sortable prop="cpu_usage">
        <template #default="{ row }">
          <el-progress :percentage="Math.round(row.cpu_usage || 0)" :stroke-width="6" :color="usageColor(row.cpu_usage)" style="width:60px" />
        </template>
      </el-table-column>
      <el-table-column :label="t('th_memory')" width="80" sortable prop="memory_usage">
        <template #default="{ row }">
          <el-progress :percentage="Math.round(row.memory_usage || 0)" :stroke-width="6" :color="usageColor(row.memory_usage)" style="width:60px" />
        </template>
      </el-table-column>
      <el-table-column :label="t('th_heartbeat')" width="100" sortable prop="last_heartbeat">
        <template #default="{ row }">{{ timeAgo(row.last_heartbeat) }}</template>
      </el-table-column>
      <el-table-column v-if="auth.isAdmin" :label="t('th_actions')" width="220" fixed="right">
        <template #default="{ row }">
          <el-button size="small" @click="router.push('/nodes/' + row.id)">{{ t('view_detail') }}</el-button>
          <el-button size="small" @click="handleControl(row.id, 'drain')">{{ t('drain_node') }}</el-button>
          <el-button type="danger" size="small" @click="handleDelete(row.id)">{{ t('delete_node') }}</el-button>
        </template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { nodesApi } from '@/api/nodes'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo, statusBadge } from '@/utils'
import { ElMessage, ElMessageBox } from 'element-plus'

const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(false)
const nodes = ref<any[]>([])
const nodeStats = ref<any>({})
const selectedIds = ref<string[]>([])
const tableRef = ref()
const searchText = ref('')
const statusFilter = ref('')
let debounceTimer: any = null

function statusType(s: string) { return statusBadge(s).type }
function usageColor(v: number) {
  if (v > 80) return '#ef4444'
  if (v > 50) return '#f59e0b'
  return '#10b981'
}

function debounceLoad() {
  clearTimeout(debounceTimer)
  debounceTimer = setTimeout(load, 300)
}

async function load() {
  loading.value = true
  try {
    const params: any = { limit: 200 }
    if (searchText.value) params.search = searchText.value
    if (statusFilter.value) params.status = statusFilter.value
    const [nd, st]: any[] = await Promise.all([nodesApi.list(params), nodesApi.stats()])
    nodes.value = nd.data || []
    nodeStats.value = st || {}
  } finally { loading.value = false }
}

function onSelectionChange(rows: any[]) {
  selectedIds.value = rows.map((r: any) => r.id)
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

async function handleControl(id: string, action: string) {
  try {
    await ElMessageBox.confirm(t(confirmMap[action] || 'drain_confirm'), { type: 'warning' })
    await nodesApi.control(id, action)
    ElMessage.success(t(successMap[action] || 'node_draining'))
    load()
  } catch {}
}

async function handleDelete(id: string) {
  try {
    await ElMessageBox.confirm(t('delete_node_confirm'), { type: 'warning' })
    await nodesApi.delete(id)
    ElMessage.success(t('node_deleted'))
    load()
  } catch {}
}

async function handleBatchDrain() {
  if (!selectedIds.value.length) return
  try {
    await ElMessageBox.confirm(t('batch_drain_confirm', { n: selectedIds.value.length }), { type: 'warning' })
    await Promise.all(selectedIds.value.map(id => nodesApi.control(id, 'drain')))
    ElMessage.success(t('node_draining'))
    selectedIds.value = []
    load()
  } catch {}
}

async function handleBatchDelete() {
  if (!selectedIds.value.length) return
  try {
    await ElMessageBox.confirm(t('batch_delete_nodes_confirm', { n: selectedIds.value.length }), { type: 'warning' })
    await Promise.all(selectedIds.value.map(id => nodesApi.delete(id)))
    ElMessage.success(t('node_deleted'))
    selectedIds.value = []
    load()
  } catch {}
}

onMounted(load)
useAutoRefresh(load)
onUnmounted(() => clearTimeout(debounceTimer))
</script>
