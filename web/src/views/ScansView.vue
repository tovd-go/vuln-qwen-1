<template>
  <div>
    <div class="page-header">
      <div style="display:flex;align-items:center;gap:8px">
        <h3 v-if="projectFilter" style="margin:0;font-size:15px">{{ filteredProjectName }}</h3>
        <el-button v-if="projectFilter" size="small" @click="clearFilter">✕ {{ t('clear_filter') }}</el-button>
      </div>
      <div style="display:flex;gap:8px">
        <el-button v-if="selectedIds.length" type="danger" size="small" @click="handleBatchDelete">{{ t('batch_delete') }} ({{ selectedIds.length }})</el-button>
        <el-button v-if="auth.isAdmin" type="danger" size="small" plain @click="handleDeleteAll">{{ t('delete_all_tasks') }}</el-button>
        <el-button size="small" @click="handleExport">{{ t('export_csv') }}</el-button>
        <el-button type="primary" @click="openCreateScan">{{ t('new_scan') }}</el-button>
      </div>
    </div>

    <div class="stat-cards">
      <div class="stat-card"><div class="label">{{ t('total') }}</div><div class="value">{{ total }}</div></div>
      <div class="stat-card green"><div class="label">{{ t('th_completed') }}</div><div class="value">{{ scans.filter(s=>s.status==='completed').length }}</div></div>
      <div class="stat-card orange"><div class="label">{{ t('th_running') }}</div><div class="value">{{ scans.filter(s=>s.status==='running').length }}</div></div>
      <div class="stat-card red"><div class="label">{{ t('th_failed') }}</div><div class="value">{{ scans.filter(s=>s.status==='failed').length }}</div></div>
    </div>

    <div style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
      <el-select v-model="projectFilter" :placeholder="t('all_projects')" style="width:200px" clearable @change="onFilterChange">
        <el-option :label="t('all_projects')" value="" />
        <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
      </el-select>
    </div>

    <el-table ref="tableRef" :data="scans" v-loading="loading" @selection-change="onSelectionChange" style="width:100%" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}" :default-sort="{prop:'created_at',order:'descending'}">
      <el-table-column type="selection" width="40" />
      <el-table-column :label="t('th_name')" min-width="180" sortable prop="name">
        <template #default="{ row }">
          <span style="cursor:pointer;color:#3b82f6" @click="openDetail(row.id)">{{ row.name }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="tool_name" :label="t('th_tool')" width="100" sortable>
        <template #default="{ row }"><span class="tool-badge">{{ row.tool_name || '-' }}</span></template>
      </el-table-column>
      <el-table-column prop="status" :label="t('th_status')" width="100" sortable>
        <template #default="{ row }"><el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag></template>
      </el-table-column>
      <el-table-column :label="t('project')" width="120" show-overflow-tooltip>
        <template #default="{ row }">{{ getProjectName(row.project_id) || '-' }}</template>
      </el-table-column>
      <el-table-column :label="t('th_targets')" min-width="160" show-overflow-tooltip>
        <template #default="{ row }">{{ (row.targets || []).join(', ') }}</template>
      </el-table-column>
      <el-table-column prop="worker_name" label="Worker" width="100" show-overflow-tooltip sortable />
      <el-table-column :label="t('assets_found')" width="70" sortable :sort-method="(a: any,b: any) => (a.result_summary?.assets_found||0)-(b.result_summary?.assets_found||0)">
        <template #default="{ row }">{{ row.result_summary?.assets_found || 0 }}</template>
      </el-table-column>
      <el-table-column :label="t('vulnerabilities_found')" width="70" sortable :sort-method="(a: any,b: any) => (a.result_summary?.vulns_found||0)-(b.result_summary?.vulns_found||0)">
        <template #default="{ row }">{{ row.result_summary?.vulns_found || 0 }}</template>
      </el-table-column>
      <el-table-column prop="created_at" :label="t('th_created')" width="80" sortable>
        <template #default="{ row }">{{ timeAgo(row.created_at) }}</template>
      </el-table-column>
      <el-table-column :label="t('th_actions')" width="120">
        <template #default="{ row }">
          <el-button v-if="row.status==='pending'||row.status==='running'" type="warning" size="small" link @click="handleCancel(row.id)">{{ t('cancel_btn') }}</el-button>
          <el-button type="danger" size="small" link @click="handleDelete(row.id)">{{ t('del') }}</el-button>
          <el-button size="small" link @click="viewReport(row.id)">{{ t('view_report') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <div style="display:flex;justify-content:center;margin-top:16px" v-if="total > pageSize">
      <el-pagination :current-page="page" :page-size="pageSize" :total="total" layout="prev, pager, next" @current-change="onPageChange" />
    </div>

    <!-- Create Scan Modal -->
    <el-dialog v-model="showCreate" :title="t('create_scan')" width="560px">
      <el-form label-position="top">
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item :label="t('project')">
              <el-select v-model="scanForm.project_id" clearable style="width:100%">
                <el-option :label="t('all_projects')" value="" />
                <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('scan_name')">
              <el-input v-model="scanForm.name" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item :label="t('scan_type_label')">
              <el-select v-model="scanForm.scan_type" style="width:100%">
                <el-option value="full" :label="t('full_scan')" />
                <el-option value="vuln" :label="t('vuln_scan')" />
                <el-option value="port" :label="t('port_scan')" />
                <el-option value="fingerprint" :label="t('http_fingerprint')" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('priority_label')">
              <el-input-number v-model="scanForm.priority" :min="1" :max="10" style="width:100%" />
            </el-form-item>
          </el-col>
        </el-row>
        <div style="padding:8px 12px;background:#0f172a;border:1px solid #334155;border-radius:6px;margin-bottom:14px;font-size:12px;color:#06b6d4">
          {{ t('auto_detect') }}
        </div>
        <el-form-item :label="t('targets_label')">
          <el-input v-model="scanForm.targetsText" type="textarea" :rows="5" placeholder="192.168.1.0/24&#10;10.0.0.1&#10;http://example.com&#10;example.com" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleCreateScan" :loading="creating">{{ t('start_scan') }}</el-button>
      </template>
    </el-dialog>

    <!-- Scan Detail Modal -->
    <el-dialog v-model="showDetailModal" :title="t('scan_detail')" width="700px">
      <template v-if="scanDetail">
        <div class="stat-cards" style="grid-template-columns:repeat(3,1fr)">
          <div class="stat-card"><div class="label">{{ t('th_status') }}</div><div class="value"><el-tag :type="statusType(scanDetail.status)">{{ scanDetail.status }}</el-tag></div></div>
          <div class="stat-card green"><div class="label">{{ t('assets_found') }}</div><div class="value">{{ scanDetail.result_summary?.assets_found || 0 }}</div></div>
          <div class="stat-card red"><div class="label">{{ t('vulnerabilities_found') }}</div><div class="value">{{ scanDetail.result_summary?.vulns_found || 0 }}</div></div>
        </div>
        <div class="detail-grid">
          <dt>ID</dt><dd>{{ scanDetail.id }}</dd>
          <dt>{{ t('project') }}</dt><dd>{{ getProjectName(scanDetail.project_id) || '-' }}</dd>
          <dt>{{ t('scan_type') }}</dt><dd>{{ scanDetail.scan_type }}</dd>
          <dt>{{ t('tool') }}</dt><dd><span class="tool-badge">{{ scanDetail.tool_name || '-' }}</span></dd>
          <dt>Worker</dt><dd>{{ scanDetail.worker_name || '-' }}</dd>
          <dt>{{ t('targets') }}</dt><dd>{{ (scanDetail.targets || []).join(', ') }}</dd>
          <dt>{{ t('created') }}</dt><dd>{{ scanDetail.created_at || '-' }}</dd>
          <dt>{{ t('started') }}</dt><dd>{{ scanDetail.started_at || '-' }}</dd>
          <dt>{{ t('completed') }}</dt><dd>{{ scanDetail.completed_at || '-' }}</dd>
        </div>
        <div v-if="scanDetail.error_message" style="margin-top:16px">
          <h4 style="color:#ef4444;font-size:13px">{{ t('error') }}</h4>
          <div class="code-block">{{ scanDetail.error_message }}</div>
        </div>
      </template>
    </el-dialog>

    <!-- Report Modal -->
    <el-dialog v-model="showReportModal" :title="t('view_report')" width="85%" top="2vh">
      <div v-if="reportLoading" style="text-align:center;padding:40px;color:#94a3b8">{{ t('loading') }}</div>
      <iframe v-else-if="reportContent && reportContent.trimStart().startsWith('<')" :srcdoc="reportContent" sandbox="allow-same-origin" style="width:100%;height:70vh;border:1px solid #334155;border-radius:6px;background:#fff" />
      <div v-else-if="reportContent" class="code-block" style="max-height:70vh;white-space:pre-wrap;overflow:auto">{{ reportContent }}</div>
      <div v-else style="text-align:center;padding:40px;color:#64748b">{{ t('no_data') }}</div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, computed, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { scansApi } from '@/api/scans'
import { projectsApi } from '@/api/projects'
import { exportsApi } from '@/api/exports'
import { reportsApi } from '@/api/reports'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo, statusBadge } from '@/utils'
import { ElMessage, ElMessageBox } from 'element-plus'
import { useAuthStore } from '@/stores/auth'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(false)
const creating = ref(false)
const scans = ref<any[]>([])
const projects = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = 30
const projectFilter = ref('')
const showCreate = ref(false)
const showDetailModal = ref(false)
const scanDetail = ref<any>(null)
const tableRef = ref()
const selectedIds = ref<string[]>([])
const showReportModal = ref(false)
const reportContent = ref('')
const reportLoading = ref(false)

async function viewReport(taskId: string) {
  showReportModal.value = true
  reportLoading.value = true
  reportContent.value = ''
  try {
    const res: any = await reportsApi.getTaskReport(taskId)
    reportContent.value = typeof res === 'string' ? res : JSON.stringify(res, null, 2)
  } catch {
    reportContent.value = ''
  } finally {
    reportLoading.value = false
  }
}

// Read project_id from URL query param on mount and when route changes
watch(() => route.query.project_id, (val) => {
  if (val && typeof val === 'string') {
    projectFilter.value = val
  }
}, { immediate: true })

const filteredProjectName = computed(() => {
  const p = projects.value.find((x: any) => x.id === projectFilter.value)
  return p ? p.name : ''
})

function getProjectName(pid?: string | null): string {
  if (!pid) return ''
  const p = projects.value.find((x: any) => x.id === pid)
  return p ? p.name : ''
}

const scanForm = reactive({ name: '', scan_type: 'full', priority: 5, project_id: '', targetsText: '' })

function statusType(s: string) { return statusBadge(s).type }

async function load() {
  loading.value = true
  try {
    const params: any = { limit: pageSize, offset: (page.value - 1) * pageSize }
    if (projectFilter.value) params.project_id = projectFilter.value
    const [scanRes, projRes]: any[] = await Promise.all([
      scansApi.list(params),
      projectsApi.list({ limit: 100 }).catch(() => ({ data: [] })),
    ])
    scans.value = scanRes.data || []
    total.value = scanRes.total || 0
    projects.value = projRes.data || []
  } finally { loading.value = false }
}

function onFilterChange() {
  page.value = 1
  // Sync URL query param
  if (projectFilter.value) {
    router.replace({ query: { project_id: projectFilter.value } })
  } else {
    router.replace({ query: {} })
  }
  load()
}

function clearFilter() {
  projectFilter.value = ''
  router.replace({ query: {} })
  page.value = 1
  load()
}

function onPageChange(p: number) { page.value = p; load() }

function onSelectionChange(rows: any[]) {
  selectedIds.value = rows.map(r => r.id)
}

async function openCreateScan() {
  try { const res: any = await projectsApi.list({ limit: 100 }); projects.value = res.data || [] } catch {}
  scanForm.name = t('new_scan_default')
  // Pre-select current project filter
  if (projectFilter.value) scanForm.project_id = projectFilter.value
  else scanForm.project_id = ''
  showCreate.value = true
}

async function handleCreateScan() {
  const targets = scanForm.targetsText.split('\n').map((s: string) => s.trim()).filter(Boolean)
  if (!targets.length) return ElMessage.warning(t('enter_target'))
  creating.value = true
  try {
    const body: any = { name: scanForm.name, scan_type: scanForm.scan_type, targets, priority: scanForm.priority }
    if (scanForm.project_id) body.project_id = scanForm.project_id
    const res: any = await scansApi.create(body)
    showCreate.value = false
    if (res.tasks_created) {
      ElMessage.success(`${res.tasks_created} tasks created (${res.total_targets} targets)`)
    } else {
      ElMessage.success(t('scan_created'))
    }
    load()
  } catch (e: any) { ElMessage.error(e.message) } finally { creating.value = false }
}

async function openDetail(id: string) {
  try {
    scanDetail.value = await scansApi.get(id)
    showDetailModal.value = true
  } catch {}
}

async function handleCancel(id: string) {
  try {
    await ElMessageBox.confirm(t('cancel_scan_confirm'), { type: 'warning' })
    await scansApi.cancel(id)
    ElMessage.success(t('scan_cancelled'))
    load()
  } catch {}
}

async function handleDelete(id: string) {
  try {
    await ElMessageBox.confirm(t('delete_scan_confirm'), { type: 'warning' })
    await scansApi.delete(id)
    ElMessage.success(t('scan_deleted'))
    load()
  } catch {}
}

async function handleBatchDelete() {
  if (!selectedIds.value.length) return
  try {
    await ElMessageBox.confirm(t('batch_delete_confirm', { n: selectedIds.value.length }), { type: 'warning' })
    await Promise.all(selectedIds.value.map(id => scansApi.delete(id)))
    ElMessage.success(t('batch_deleted'))
    selectedIds.value = []
    load()
  } catch {}
}

async function handleDeleteAll() {
  try {
    await ElMessageBox.confirm(t('delete_all_tasks_confirm'), { type: 'warning', confirmButtonText: t('confirm_delete'), cancelButtonText: t('cancel') })
    const res: any = await scansApi.deleteAll()
    ElMessage.success(t('all_tasks_deleted', { n: res.deleted || 0 }))
    load()
  } catch {}
}

async function handleExport() {
  try {
    const res: any = await exportsApi.create('scans')
    if (res.file_path) window.open(exportsApi.downloadUrl(res.file_path), '_blank')
    ElMessage.success(t('export_csv') + ' OK')
  } catch (e: any) { ElMessage.error(e.message) }
}

onMounted(load)
useAutoRefresh(load)
</script>
