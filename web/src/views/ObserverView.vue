<template>
  <div v-loading="loading">
    <h3 style="margin:0 0 20px;font-size:16px;color:#e2e8f0">{{ t('observer_title') }}</h3>

    <div class="stat-cards">
      <div class="stat-card" :class="status === 'healthy' ? 'green' : status === 'warning' ? 'orange' : 'red'">
        <div class="label">{{ t('observer_status') }}</div><div class="value">{{ status }}</div>
      </div>
      <div class="stat-card"><div class="label">{{ t('last_check') }}</div><div class="value" style="font-size:14px">{{ timeAgo(data.last_check) }}</div></div>
      <div class="stat-card orange"><div class="label">{{ t('issues_found') }}</div><div class="value">{{ data.issues_count || 0 }}</div></div>
      <div class="stat-card cyan"><div class="label">{{ t('auto_fixed') }}</div><div class="value">{{ data.auto_fixed || 0 }}</div></div>
    </div>

    <el-row :gutter="20">
      <el-col :span="12">
        <el-card shadow="never" style="background:#1e293b;border-color:#334155">
          <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('node_health') }}</span></template>
          <div class="detail-grid">
            <dt>{{ t('healthy') }}</dt><dd>{{ data.healthy_nodes || 0 }}</dd>
            <dt>{{ t('warning') }}</dt><dd>{{ data.warning_nodes || 0 }}</dd>
            <dt>Offline</dt><dd>{{ data.offline_nodes || 0 }}</dd>
          </div>
        </el-card>
      </el-col>
      <el-col :span="12">
        <el-card shadow="never" style="background:#1e293b;border-color:#334155">
          <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('task_health') }}</span></template>
          <div class="detail-grid">
            <dt>{{ t('th_completed') }} (24h)</dt><dd>{{ data.completed_24h || 0 }}</dd>
            <dt>{{ t('th_failed') }} (24h)</dt><dd>{{ data.failed_24h || 0 }}</dd>
            <dt>{{ t('pending') }}</dt><dd>{{ data.pending_count || 0 }}</dd>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never" style="margin-top:20px;background:#1e293b;border-color:#334155" v-if="data.logs?.length">
      <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('observer_logs') }}</span></template>
      <div class="code-block" style="max-height:400px">
        <div v-for="(log, i) in data.logs" :key="i" style="margin-bottom:4px">
          <span style="color:#64748b">{{ log.time }}</span>
          <span :class="'log-' + (log.level === 'ok' ? 'ok' : log.level === 'warn' ? 'warn' : log.level === 'err' ? 'err' : 'info')" style="margin-left:8px">[{{ log.level }}]</span>
          <span style="margin-left:8px">{{ log.msg }}</span>
        </div>
      </div>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { observerApi } from '@/api/observer'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { timeAgo } from '@/utils'

const { t } = useI18n()
const loading = ref(true)
const data = ref<any>({})
const status = ref('healthy')

async function load() {
  loading.value = true
  try {
    data.value = await observerApi.getStatus() || {}
    status.value = data.value.status || 'healthy'
  } finally { loading.value = false }
}

onMounted(load)
useAutoRefresh(load)
</script>
