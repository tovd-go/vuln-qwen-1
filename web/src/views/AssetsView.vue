<template>
  <div>
    <div class="page-header">
      <el-input v-model="search" :placeholder="t('search_assets')" style="max-width:300px" clearable @clear="load" @keyup.enter="load" />
      <el-button type="primary" @click="showCreate = true">{{ t('add_asset') }}</el-button>
    </div>

    <el-table :data="assets" v-loading="loading" style="width:100%" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}" :default-sort="{prop:'updated_at',order:'descending'}">
      <el-table-column prop="value" :label="t('th_value')" min-width="200" sortable>
        <template #default="{ row }">
          <span style="cursor:pointer;color:#3b82f6" @click="openDetail(row.id)">{{ row.value }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="asset_type" :label="t('th_type')" width="90" sortable>
        <template #default="{ row }"><el-tag size="small">{{ row.asset_type }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="ip" :label="t('th_ip')" width="140" sortable />
      <el-table-column prop="title" :label="t('th_title')" min-width="150" show-overflow-tooltip sortable />
      <el-table-column prop="status" :label="t('th_status')" width="90" sortable>
        <template #default="{ row }"><el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="source" :label="t('th_source')" width="90" sortable />
      <el-table-column prop="updated_at" :label="t('th_updated')" width="80" sortable>
        <template #default="{ row }">{{ timeAgo(row.updated_at) }}</template>
      </el-table-column>
      <el-table-column :label="t('th_actions')" width="70" v-if="auth.isAdmin">
        <template #default="{ row }">
          <el-button type="danger" size="small" link @click="handleDelete(row.id)">{{ t('del') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <!-- Create Modal -->
    <el-dialog v-model="showCreate" :title="t('add_asset_title')" width="500px" style="background:#1e293b">
      <el-form label-position="top">
        <el-form-item :label="t('value')">
          <el-input v-model="createForm.value" />
        </el-form-item>
        <el-form-item :label="t('type')">
          <el-select v-model="createForm.type" style="width:100%">
            <el-option value="domain" label="Domain" /><el-option value="ip" label="IP" />
            <el-option value="url" label="URL" /><el-option value="subnet" label="Subnet" />
            <el-option value="service" label="Service" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('source')">
          <el-select v-model="createForm.source" style="width:100%">
            <el-option value="manual" :label="t('manual')" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleCreate">{{ t('add') }}</el-button>
      </template>
    </el-dialog>

    <!-- Detail Modal -->
    <el-dialog v-model="showDetail" :title="t('asset_detail')" width="650px">
      <template v-if="detail">
        <div class="detail-grid">
          <dt>{{ t('th_value') }}</dt><dd>{{ detail.value }}</dd>
          <dt>{{ t('th_type') }}</dt><dd>{{ detail.asset_type }}</dd>
          <dt>{{ t('host') }}</dt><dd>{{ detail.host || '-' }}</dd>
          <dt>{{ t('th_ip') }}</dt><dd>{{ detail.ip || '-' }}</dd>
          <dt>{{ t('th_port') }}</dt><dd>{{ detail.port || '-' }}</dd>
          <dt>{{ t('status_code') }}</dt><dd>{{ detail.status_code || '-' }}</dd>
          <dt>{{ t('th_title') }}</dt><dd>{{ detail.title || '-' }}</dd>
          <dt>{{ t('tech_stack') }}</dt><dd>{{ (detail.tech_stack || []).join(', ') || '-' }}</dd>
          <dt>{{ t('th_cdn') }}</dt><dd>{{ detail.cdn || '-' }}</dd>
          <dt>{{ t('waf') }}</dt><dd>{{ detail.waf || '-' }}</dd>
          <dt>{{ t('th_status') }}</dt><dd>{{ detail.status }}</dd>
          <dt>{{ t('first_seen') }}</dt><dd>{{ detail.first_seen_at || detail.created_at || '-' }}</dd>
          <dt>{{ t('last_seen') }}</dt><dd>{{ detail.last_seen_at || '-' }}</dd>
        </div>
        <div v-if="detail.tls_info" style="margin-top:16px">
          <h4 style="color:#e2e8f0;font-size:13px">{{ t('tls_info') }}</h4>
          <div class="detail-grid">
            <dt>{{ t('tls_version') }}</dt><dd>{{ detail.tls_info.version || '-' }}</dd>
            <dt>{{ t('tls_issuer') }}</dt><dd>{{ detail.tls_info.cert_issuer || '-' }}</dd>
            <dt>{{ t('tls_subject') }}</dt><dd>{{ detail.tls_info.cert_subject || '-' }}</dd>
            <dt>{{ t('tls_expires') }}</dt><dd>{{ detail.tls_info.cert_not_after || '-' }}</dd>
          </div>
        </div>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { assetsApi } from '@/api/assets'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo, statusBadge } from '@/utils'
import { ElMessage, ElMessageBox } from 'element-plus'

const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(false)
const assets = ref<any[]>([])
const search = ref('')
const showCreate = ref(false)
const showDetail = ref(false)
const detail = ref<any>(null)
const createForm = reactive({ value: '', type: 'domain', source: 'manual' })

function statusType(s: string) { return statusBadge(s).type }

async function load() {
  loading.value = true
  try {
    const res: any = await assetsApi.list({ limit: 100, search: search.value || undefined })
    assets.value = res.data || []
  } finally { loading.value = false }
}

async function openDetail(id: string) {
  try {
    detail.value = await assetsApi.get(id)
    showDetail.value = true
  } catch {}
}

async function handleCreate() {
  if (!createForm.value) return ElMessage.warning(t('enter_value'))
  try {
    await assetsApi.create(createForm)
    ElMessage.success(t('asset_added'))
    showCreate.value = false
    createForm.value = ''
    load()
  } catch (e: any) { ElMessage.error(e.message) }
}

async function handleDelete(id: string) {
  try {
    await ElMessageBox.confirm(t('delete_confirm_asset'), { type: 'warning' })
    await assetsApi.delete(id)
    ElMessage.success(t('asset_deleted'))
    load()
  } catch {}
}

onMounted(load)
useAutoRefresh(load)
</script>
