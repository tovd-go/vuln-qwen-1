<template>
  <div>
    <div class="page-header">
      <div style="display:flex;align-items:center">
        <el-button @click="router.push('/projects')" link>&larr; {{ t('back_to_nodes') }}</el-button>
        <span style="color:#e2e8f0;font-size:15px;margin-left:12px">{{ t('project') }}: {{ projectName }}</span>
      </div>
      <el-button type="primary" size="small" @click="handleExport" :loading="exporting" :disabled="!reports.length">{{ t('export_reports') }}</el-button>
    </div>

    <el-card v-for="r in reports" :key="r.tool" shadow="never" style="background:#1e293b;border-color:#334155;margin-bottom:16px">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span style="color:#e2e8f0;font-size:14px">
            <span class="tool-badge" style="margin-right:8px">{{ r.tool }}</span>
            {{ r.file_count }} {{ t('scan_tasks') }} &middot; {{ (r.total_size / 1024).toFixed(1) }}KB
          </span>
          <el-button size="small" @click="viewReport(r.tool)">{{ t('view_detail') }}</el-button>
        </div>
      </template>
    </el-card>

    <div v-if="!reports.length && !loading" style="text-align:center;padding:40px;color:#64748b">{{ t('no_data') }}</div>

    <!-- Report Content Modal -->
    <el-dialog v-model="showReport" :title="currentTool + ' Report'" width="90%" top="2vh">
      <div v-if="reportType === 'html'">
        <iframe :srcdoc="reportHtml" sandbox="allow-same-origin" style="width:100%;height:75vh;border:1px solid #334155;border-radius:6px;background:#fff" />
      </div>
      <div v-else-if="reportType === 'list'">
        <el-table :data="rawFiles" size="small" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
          <el-table-column prop="task_id" :label="t('th_name')" />
          <el-table-column prop="filename" :label="t('th_tool')" />
          <el-table-column :label="t('th_status')" width="100">
            <template #default="{ row }">{{ (row.size / 1024).toFixed(1) }}KB</template>
          </el-table-column>
          <el-table-column :label="t('th_actions')" width="100">
            <template #default="{ row }">
              <el-button size="small" link @click="viewRaw(row)">{{ t('view_detail') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
      <div v-else-if="reportType === 'text'">
        <div class="code-block" style="max-height:70vh;white-space:pre-wrap">{{ reportText }}</div>
      </div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { reportsApi } from '@/api/reports'
import { projectsApi } from '@/api/projects'
import { ElMessage } from 'element-plus'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()
const loading = ref(true)
const reports = ref<any[]>([])
const projectName = ref('')
const showReport = ref(false)
const currentTool = ref('')
const reportType = ref<'html' | 'text' | 'list'>('text')
const reportText = ref('')
const reportHtml = ref('')
const rawFiles = ref<any[]>([])
const exporting = ref(false)

const projectId = route.params.id as string

async function load() {
  loading.value = true
  try {
    const [repRes, projRes]: any[] = await Promise.all([
      reportsApi.listProjectReports(projectId),
      projectsApi.list({ limit: 100 }).catch(() => ({ data: [] })),
    ])
    reports.value = repRes.data || []
    const proj = (projRes.data || []).find((p: any) => p.id === projectId)
    projectName.value = proj ? proj.name : projectId
  } finally { loading.value = false }
}

async function handleExport() {
  exporting.value = true
  try {
    const res: any = await reportsApi.downloadReports(projectId)
    const blob = new Blob([res], { type: 'application/zip' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = (projectName.value || 'reports') + '_reports.zip'
    a.click()
    URL.revokeObjectURL(url)
  } catch {
    ElMessage.error(t('error_prefix'))
  } finally { exporting.value = false }
}

async function viewReport(tool: string) {
  currentTool.value = tool
  try {
    const res: any = await reportsApi.getToolReport(projectId, tool)
    // With responseType:'text', responses come as strings.
    // Try JSON parse first to detect list vs raw content.
    if (typeof res === 'string') {
      try {
        const parsed = JSON.parse(res)
        if (parsed?.data && Array.isArray(parsed.data)) {
          reportType.value = 'list'
          rawFiles.value = parsed.data
          showReport.value = true
          return
        }
      } catch {}
      if (res.trimStart().startsWith('<')) {
        reportType.value = 'html'
        reportHtml.value = res
      } else {
        reportType.value = 'text'
        reportText.value = res
      }
      showReport.value = true
    } else if (res?.data) {
      reportType.value = 'list'
      rawFiles.value = res.data
      showReport.value = true
    }
  } catch {
    reportType.value = 'text'
    reportText.value = t('no_data')
    showReport.value = true
  }
}

async function viewRaw(row: any) {
  try {
    const res: any = await reportsApi.getRawReport(projectId, currentTool.value, row.filename)
    if (typeof res === 'string') {
      if (res.trimStart().startsWith('<')) {
        reportType.value = 'html'
        reportHtml.value = res
      } else {
        reportType.value = 'text'
        reportText.value = res
      }
    }
  } catch {
    reportType.value = 'text'
    reportText.value = t('no_data')
  }
}

onMounted(load)
</script>
