<template>
  <div v-loading="loading">
    <div class="page-header">
      <h3 style="margin:0;font-size:16px">{{ t('nav_tenants') }}</h3>
      <el-button type="primary" @click="showCreate = true">{{ t('create_org') }}</el-button>
    </div>

    <el-card shadow="never" style="background:#1e293b;border-color:#334155;margin-bottom:20px">
      <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('nav_tenants') }}</span></template>
      <el-table :data="tenants" size="small" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
        <el-table-column prop="name" :label="t('org_name')" /><el-table-column prop="slug" :label="t('org_slug')" />
        <el-table-column prop="status" :label="t('th_status')" width="80" /><el-table-column prop="plan" label="Plan" width="80" />
      </el-table>
    </el-card>

    <el-card shadow="never" style="background:#1e293b;border-color:#334155">
      <template #header><span style="color:#e2e8f0;font-size:14px">{{ t('users') }}</span></template>
      <el-table :data="users" size="small" :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}">
        <el-table-column prop="username" :label="t('username')" /><el-table-column prop="email" :label="t('th_email')" />
        <el-table-column prop="role" :label="t('th_role')" width="120" /><el-table-column prop="status" :label="t('th_status')" width="100" />
        <el-table-column prop="last_login" :label="t('th_last_login')" width="160" />
      </el-table>
    </el-card>

    <el-dialog v-model="showCreate" :title="t('create_org')" width="460px">
      <el-form label-position="top">
        <el-form-item :label="t('org_name')"><el-input v-model="form.name" /></el-form-item>
        <el-form-item :label="t('org_slug')"><el-input v-model="form.slug" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleCreate">{{ t('add') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { tenantsApi } from '@/api/tenants'
import { ElMessage } from 'element-plus'

const { t } = useI18n()
const loading = ref(true)
const tenants = ref<any[]>([])
const users = ref<any[]>([])
const showCreate = ref(false)
const form = reactive({ name: '', slug: '' })

async function load() {
  loading.value = true
  try {
    const [tRes, uRes]: any[] = await Promise.all([tenantsApi.list(), tenantsApi.listUsers()])
    tenants.value = tRes.data || []
    users.value = uRes.data || []
  } finally { loading.value = false }
}

async function handleCreate() {
  try { await tenantsApi.create({ ...form }); ElMessage.success(t('tenant_created')); showCreate.value = false; load() }
  catch (e: any) { ElMessage.error(e.message) }
}

onMounted(load)
</script>
