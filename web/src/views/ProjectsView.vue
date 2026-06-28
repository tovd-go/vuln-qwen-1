<template>
  <div>
    <div class="page-header">
      <h3 style="font-size:14px;margin:0">{{ t('nav_projects') }} ({{ projects.length }})</h3>
      <el-button v-if="auth.isAdmin" type="primary" @click="showCreate = true">{{ t('create_project') }}</el-button>
    </div>

    <el-table :data="projects" v-loading="loading" style="width:100%" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
      <el-table-column :label="t('project_name')" min-width="200">
        <template #default="{ row }">
          <span style="cursor:pointer;color:#3b82f6" @click="goToScans(row.id)">{{ row.name }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="description" :label="t('project_desc')" min-width="200" />
      <el-table-column prop="status" :label="t('th_status')" width="100">
        <template #default="{ row }"><el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="created_at" :label="t('th_created')" width="80">
        <template #default="{ row }">{{ timeAgo(row.created_at) }}</template>
      </el-table-column>
      <el-table-column v-if="auth.isAdmin" :label="t('th_actions')" width="240">
        <template #default="{ row }">
          <el-button size="small" @click="router.push('/projects/' + row.id + '/reports')">{{ t('view_report') }}</el-button>
          <el-button size="small" @click="openEdit(row)">{{ t('edit_project') }}</el-button>
          <el-button type="danger" size="small" @click="handleDelete(row.id)">{{ t('delete_node') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="showCreate" :title="t('create_project')" width="460px">
      <el-form label-position="top">
        <el-form-item :label="t('project_name')"><el-input v-model="form.name" /></el-form-item>
        <el-form-item :label="t('project_desc')"><el-input v-model="form.description" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleCreate">{{ t('add') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="showEdit" :title="t('edit_project')" width="460px">
      <el-form label-position="top">
        <el-form-item :label="t('project_name')"><el-input v-model="form.name" /></el-form-item>
        <el-form-item :label="t('project_desc')"><el-input v-model="form.description" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showEdit = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleUpdate">{{ t('save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { projectsApi } from '@/api/projects'
import { timeAgo, statusBadge } from '@/utils'
import { ElMessage, ElMessageBox } from 'element-plus'

const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const projects = ref<any[]>([])
const loading = ref(false)
const showCreate = ref(false)
const showEdit = ref(false)
const editId = ref('')
const form = reactive({ name: '', description: '' })

function statusType(s: string) { return statusBadge(s).type }

async function load() {
  loading.value = true
  try { const res: any = await projectsApi.list({ limit: 100 }); projects.value = res.data || [] } catch (e: any) { ElMessage.error(e.message) }
  finally { loading.value = false }
}

function goToScans(projectId: string) {
  router.push({ path: '/scans', query: { project_id: projectId } })
}

function openEdit(row: any) {
  editId.value = row.id
  form.name = row.name
  form.description = row.description || ''
  showEdit.value = true
}

async function handleCreate() {
  if (!form.name) return
  try { await projectsApi.create({ ...form }); ElMessage.success(t('project_name')); showCreate.value = false; load() } catch (e: any) { ElMessage.error(e.message) }
}

async function handleUpdate() {
  try { await projectsApi.update(editId.value, { ...form }); ElMessage.success(t('save')); showEdit.value = false; load() } catch (e: any) { ElMessage.error(e.message) }
}

async function handleDelete(id: string) {
  try {
    await ElMessageBox.confirm(t('delete_project_confirm'), { type: 'warning' })
    await projectsApi.delete(id)
    ElMessage.success(t('project_deleted'))
    load()
  } catch {}
}

onMounted(load)
</script>
