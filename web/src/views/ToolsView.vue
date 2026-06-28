<template>
  <div>
    <div class="page-header">
      <span />
      <el-button type="primary" @click="openCreate">{{ t('create_tool') }}</el-button>
    </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px">
      <el-card v-for="tp in tools" :key="tp.id" shadow="never" style="background:#1e293b;border-color:#334155">
        <div style="display:flex;justify-content:space-between;align-items:start;margin-bottom:12px">
          <div>
            <div style="font-size:15px;font-weight:700;color:#e2e8f0">{{ tp.display_name || tp.name }}</div>
            <div style="font-size:12px;color:#94a3b8">{{ tp.description || '' }}</div>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            <el-tag v-if="tp.is_builtin" size="small" type="primary">{{ t('builtin') }}</el-tag>
            <el-switch v-model="tp.enabled" size="small" @change="toggleEnabled(tp)" :disabled="tp.is_builtin" />
          </div>
        </div>
        <div style="display:flex;gap:16px;font-size:12px;color:#94a3b8;margin-bottom:10px">
          <span>{{ t('category') }}: <span style="color:#e2e8f0">{{ tp.category }}</span></span>
          <span>{{ t('version') }}: <span style="color:#e2e8f0">{{ tp.version || '-' }}</span></span>
          <span>{{ t('output') }}: <span style="color:#e2e8f0">{{ tp.output_type }}</span></span>
        </div>
        <div style="display:flex;gap:8px">
          <span class="tool-badge">{{ tp.output_parser }}</span>
        </div>
        <el-collapse style="margin-top:12px;border:none">
          <el-collapse-item :title="t('template')" style="color:#94a3b8">
            <div v-if="editingToolId === tp.id">
              <el-input v-model="editingTemplate" type="textarea" :rows="4" style="font-family:monospace;font-size:12px" />
              <div style="display:flex;gap:8px;margin-top:8px">
                <el-button type="primary" size="small" @click="saveTemplate(tp.id)">{{ t('save') }}</el-button>
                <el-button size="small" @click="editingToolId = ''">{{ t('cancel') }}</el-button>
              </div>
            </div>
            <div v-else style="position:relative">
              <div class="code-block" style="font-size:11px;min-height:30px;cursor:pointer" @click="startEditTemplate(tp)" :title="t('edit_tool')">
                {{ tp.exec_template || '(empty)' }}
              </div>
            </div>
          </el-collapse-item>
        </el-collapse>
        <div style="display:flex;gap:8px;margin-top:10px">
          <el-button size="small" @click="openEdit(tp)">{{ t('edit_tool') }}</el-button>
          <el-button type="danger" size="small" @click="handleDelete(tp)" v-if="!tp.is_builtin">{{ t('del') }}</el-button>
        </div>
      </el-card>
    </div>

    <!-- Create Tool -->
    <el-dialog v-model="showCreate" :title="t('create_tool')" width="600px">
      <el-form label-position="top">
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item :label="t('tool_name')"><el-input v-model="toolForm.name" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="t('display_name')"><el-input v-model="toolForm.display_name" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="8"><el-form-item :label="t('category')"><el-select v-model="toolForm.category" style="width:100%"><el-option value="scanner" /><el-option value="enumerator" /><el-option value="fingerprint" /><el-option value="exploit" /><el-option value="custom" /></el-select></el-form-item></el-col>
          <el-col :span="8"><el-form-item :label="t('output_type')"><el-select v-model="toolForm.output_type" style="width:100%"><el-option value="json" /><el-option value="txt" /><el-option value="csv" /><el-option value="xml" /></el-select></el-form-item></el-col>
          <el-col :span="8"><el-form-item :label="t('output_parser')"><el-input v-model="toolForm.output_parser" /></el-form-item></el-col>
        </el-row>
        <el-form-item :label="t('exec_template')"><el-input v-model="toolForm.exec_template" type="textarea" :rows="3" placeholder="{{.Binary}} -t {{.TargetsFile}} -o {{.OutputFile}}" /></el-form-item>
        <el-form-item :label="t('description')"><el-input v-model="toolForm.description" /></el-form-item>
        <el-form-item label="Version"><el-input v-model="toolForm.version" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleCreate" :loading="creating">{{ t('add') }}</el-button>
      </template>
    </el-dialog>

    <!-- Edit Tool -->
    <el-dialog v-model="showEdit" :title="t('edit_tool')" width="600px">
      <el-form label-position="top" v-if="editForm">
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item :label="t('display_name')"><el-input v-model="editForm.display_name" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="t('description')"><el-input v-model="editForm.description" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="8"><el-form-item :label="t('category')"><el-select v-model="editForm.category" style="width:100%"><el-option value="scanner" /><el-option value="enumerator" /><el-option value="fingerprint" /><el-option value="exploit" /><el-option value="custom" /></el-select></el-form-item></el-col>
          <el-col :span="8"><el-form-item :label="t('output_type')"><el-select v-model="editForm.output_type" style="width:100%"><el-option value="json" /><el-option value="txt" /><el-option value="csv" /><el-option value="xml" /></el-select></el-form-item></el-col>
          <el-col :span="8"><el-form-item :label="t('output_parser')"><el-input v-model="editForm.output_parser" /></el-form-item></el-col>
        </el-row>
        <el-form-item :label="t('exec_template')"><el-input v-model="editForm.exec_template" type="textarea" :rows="3" /></el-form-item>
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item label="Version"><el-input v-model="editForm.version" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="t('default_args') + ' (JSON)'"><el-input v-model="editForm.default_args_text" /></el-form-item></el-col>
        </el-row>
      </el-form>
      <template #footer>
        <el-button @click="showEdit = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleUpdate" :loading="updating">{{ t('save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { toolsApi } from '@/api/tools'
import { ElMessage, ElMessageBox } from 'element-plus'

const { t } = useI18n()
const tools = ref<any[]>([])
const loading = ref(false)
const showCreate = ref(false)
const showEdit = ref(false)
const creating = ref(false)
const updating = ref(false)
const editId = ref('')
const editingToolId = ref('')
const editingTemplate = ref('')

const emptyToolForm = { name: '', display_name: '', category: 'scanner', output_type: 'json', output_parser: 'line_per_result', exec_template: '', description: '', version: '1.0.0' }
const toolForm = reactive({ ...emptyToolForm })
const editForm = reactive({ display_name: '', exec_template: '', description: '', category: 'scanner', output_type: 'json', output_parser: '', version: '', default_args_text: '{}' })

async function load() {
  loading.value = true
  try {
    const res: any = await toolsApi.list()
    tools.value = res.data || []
  } catch (e: any) {
    ElMessage.error(e.message || 'Failed to load tools')
  } finally {
    loading.value = false
  }
}

function openCreate() {
  Object.assign(toolForm, emptyToolForm)
  showCreate.value = true
}

function startEditTemplate(tp: any) {
  editingToolId.value = tp.id
  editingTemplate.value = tp.exec_template || ''
}

async function saveTemplate(id: string) {
  try {
    await toolsApi.update(id, { exec_template: editingTemplate.value })
    ElMessage.success(t('tool_updated'))
    editingToolId.value = ''
    load()
  } catch (e: any) {
    ElMessage.error(e.message || t('error_prefix'))
  }
}

function openEdit(tp: any) {
  editId.value = tp.id
  editForm.display_name = tp.display_name || ''
  editForm.exec_template = tp.exec_template || ''
  editForm.description = tp.description || ''
  editForm.category = tp.category || 'scanner'
  editForm.output_type = tp.output_type || 'json'
  editForm.output_parser = tp.output_parser || ''
  editForm.version = tp.version || ''
  editForm.default_args_text = JSON.stringify(tp.default_args || {}, null, 2)
  showEdit.value = true
}

async function handleCreate() {
  creating.value = true
  try {
    await toolsApi.create({ ...toolForm, default_args: {} })
    ElMessage.success(t('tool_created'))
    showCreate.value = false
    load()
  } catch (e: any) {
    ElMessage.error(e.message || t('error_prefix'))
  } finally {
    creating.value = false
  }
}

async function handleUpdate() {
  let args: any = undefined
  const text = editForm.default_args_text.trim()
  if (text) {
    try {
      args = JSON.parse(text)
    } catch {
      ElMessage.error('default_args JSON parse error')
      return
    }
  }
  updating.value = true
  try {
    const payload: any = {
      display_name: editForm.display_name,
      category: editForm.category,
      exec_template: editForm.exec_template,
      output_type: editForm.output_type,
      output_parser: editForm.output_parser,
      description: editForm.description,
      version: editForm.version,
    }
    if (args !== undefined) {
      payload.default_args = args
    }
    await toolsApi.update(editId.value, payload)
    ElMessage.success(t('tool_updated'))
    showEdit.value = false
    load()
  } catch (e: any) {
    ElMessage.error(e.message || t('error_prefix'))
  } finally {
    updating.value = false
  }
}

async function handleDelete(tp: any) {
  try {
    await ElMessageBox.confirm(t('delete_confirm_tool'), { type: 'warning' })
  } catch {
    return
  }
  try {
    await toolsApi.delete(tp.id)
    ElMessage.success(t('tool_deleted'))
    load()
  } catch (e: any) {
    ElMessage.error(e.message || t('error_prefix'))
  }
}

async function toggleEnabled(tp: any) {
  try {
    await toolsApi.update(tp.id, { enabled: tp.enabled })
    ElMessage.success(t('tool_updated'))
  } catch (e: any) {
    tp.enabled = !tp.enabled
    ElMessage.error(e.message || t('error_prefix'))
  }
}

onMounted(load)
</script>
