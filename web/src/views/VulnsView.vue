<template>
  <div>
    <div style="display:flex;gap:8px;margin-bottom:16px;align-items:center">
      <el-select v-model="sevFilter" style="width:160px" @change="load">
        <el-option :label="t('all_severities')" value="" />
        <el-option value="critical" :label="t('critical')" /><el-option value="high" label="High" />
        <el-option value="medium" :label="t('medium')" /><el-option value="low" :label="t('low')" />
        <el-option value="info" label="Info" />
      </el-select>
      <el-select v-model="statusFilter" style="width:160px" @change="load">
        <el-option :label="t('all_status')" value="" />
        <el-option value="open" :label="t('open')" /><el-option value="confirmed" :label="t('confirmed')" />
        <el-option value="fixed" :label="t('fixed')" /><el-option value="false_positive" :label="t('false_positive')" />
      </el-select>
    </div>

    <el-table :data="vulns" v-loading="loading" style="width:100%" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}" :default-sort="{prop:'created_at',order:'descending'}">
      <el-table-column :label="t('th_severity')" width="100" sortable :sort-method="(a: any,b: any) => sevOrder(a.severity)-sevOrder(b.severity)">
        <template #default="{ row }"><el-tag :type="sevType(row.severity)" size="small">{{ row.severity }}</el-tag></template>
      </el-table-column>
      <el-table-column :label="t('th_name')" min-width="200" sortable prop="name">
        <template #default="{ row }">
          <span style="cursor:pointer;color:#3b82f6" @click="openDetail(row.id)">{{ (row.name || '').substring(0, 60) }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('th_status')" width="100" sortable prop="status">
        <template #default="{ row }"><el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="template_id" :label="t('th_template')" width="140" show-overflow-tooltip sortable />
      <el-table-column prop="cve_id" :label="t('th_cve')" width="120" sortable />
      <el-table-column prop="matched_at" :label="t('th_matched')" width="160" show-overflow-tooltip sortable />
      <el-table-column prop="risk_score" :label="t('th_score')" width="70" sortable />
      <el-table-column prop="created_at" :label="t('th_found')" width="80" sortable>
        <template #default="{ row }">{{ timeAgo(row.created_at) }}</template>
      </el-table-column>
      <el-table-column :label="t('th_actions')" width="140">
        <template #default="{ row }">
          <el-select v-if="row.status==='open'||row.status==='confirmed'" size="small" style="width:120px" @change="(v: string) => updateStatus(row.id, v)">
            <el-option value="" :label="t('set_status')" disabled />
            <el-option value="confirmed" :label="t('confirmed')" />
            <el-option value="fixed" :label="t('fixed')" />
            <el-option value="false_positive" :label="t('false_positive')" />
          </el-select>
        </template>
      </el-table-column>
    </el-table>

    <!-- Detail Modal -->
    <el-dialog v-model="showDetail" :title="t('vuln_detail')" width="720px">
      <template v-if="detail">
        <div style="display:flex;gap:20px;margin-bottom:20px;align-items:center">
          <el-tag :type="sevType(detail.severity)" size="large">{{ detail.severity }}</el-tag>
          <div>
            <h4 style="margin:0 0 4px;color:#e2e8f0">{{ detail.name }}</h4>
            <span style="color:#64748b;font-size:12px">{{ detail.template_id || '' }}</span>
          </div>
        </div>
        <div class="detail-grid">
          <dt>{{ t('th_status') }}</dt><dd><el-tag :type="statusType(detail.status)">{{ detail.status }}</el-tag></dd>
          <dt>{{ t('cvss_score') }}</dt><dd>{{ detail.cvss_score || '-' }}</dd>
          <dt>{{ t('risk_score') }}</dt><dd>{{ detail.risk_score || 0 }}</dd>
          <dt>{{ t('cve') }}</dt><dd>{{ detail.cve_id || '-' }}</dd>
          <dt>{{ t('matched_at') }}</dt><dd>{{ detail.matched_at || '-' }}</dd>
          <dt>{{ t('first_seen') }}</dt><dd>{{ detail.first_seen_at || '-' }}</dd>
          <dt>{{ t('last_seen') }}</dt><dd>{{ detail.last_seen_at || '-' }}</dd>
        </div>
        <div v-if="detail.proof" style="margin-top:16px"><h4 style="color:#e2e8f0;font-size:13px">{{ t('proof') }}</h4><div class="code-block">{{ detail.proof }}</div></div>
        <div v-if="detail.request" style="margin-top:16px"><h4 style="color:#e2e8f0;font-size:13px">{{ t('request') }}</h4><div class="code-block">{{ detail.request }}</div></div>
        <div v-if="detail.response" style="margin-top:16px"><h4 style="color:#e2e8f0;font-size:13px">{{ t('response') }}</h4><div class="code-block">{{ (detail.response || '').substring(0, 2000) }}</div></div>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { vulnsApi } from '@/api/vulnerabilities'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo, statusBadge, sevBadge } from '@/utils'
import { ElMessage } from 'element-plus'

const { t } = useI18n()
const loading = ref(false)
const vulns = ref<any[]>([])
const sevFilter = ref('')
const statusFilter = ref('')
const showDetail = ref(false)
const detail = ref<any>(null)

function sevType(s: string) { return sevBadge(s).type }
function sevOrder(s: string) { return ({critical:4,high:3,medium:2,low:1,info:0} as Record<string,number>)[s?.toLowerCase()] ?? 0 }
function statusType(s: string) { return statusBadge(s).type }

async function load() {
  loading.value = true
  try {
    const params: any = { limit: 50 }
    if (sevFilter.value) params.severity = sevFilter.value
    if (statusFilter.value) params.status = statusFilter.value
    const res: any = await vulnsApi.list(params)
    vulns.value = res.data || []
  } finally { loading.value = false }
}

async function openDetail(id: string) {
  try { detail.value = await vulnsApi.get(id); showDetail.value = true } catch {}
}

async function updateStatus(id: string, status: string) {
  if (!status) return
  try {
    await vulnsApi.updateStatus(id, status)
    ElMessage.success(t('status_updated'))
    showDetail.value = false
    load()
  } catch (e: any) { ElMessage.error(e.message) }
}

onMounted(load)
useAutoRefresh(load)
</script>
