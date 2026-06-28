<template>
  <div>
    <h3 style="text-align:center;margin:0 0 24px;color:#e2e8f0">{{ t('register_title') }}</h3>
    <el-form @submit.prevent="handleRegister" label-position="top">
      <el-form-item :label="t('username')">
        <el-input v-model="form.username" />
      </el-form-item>
      <el-form-item :label="t('email')">
        <el-input v-model="form.email" />
      </el-form-item>
      <el-form-item :label="t('password')">
        <el-input v-model="form.password" type="password" show-password />
      </el-form-item>
      <el-form-item :label="t('select_org')">
        <el-select v-model="form.tenant_id" style="width:100%" :placeholder="t('select_org')">
          <el-option v-for="t in tenants" :key="t.id" :label="t.name" :value="t.id" />
        </el-select>
      </el-form-item>
      <el-button type="primary" style="width:100%;margin-top:8px" :loading="loading" @click="handleRegister">
        {{ t('register_btn') }}
      </el-button>
    </el-form>
    <div style="text-align:center;margin-top:16px">
      <span style="color:#64748b;font-size:13px">{{ t('has_account') }}</span>
      <router-link to="/login" style="color:#3b82f6;font-size:13px;text-decoration:none">{{ t('go_login') }}</router-link>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { authApi } from '@/api/auth'
import { ElMessage } from 'element-plus'

const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(false)
const tenants = ref<any[]>([])
const form = reactive({ username: '', email: '', password: '', tenant_id: '' })

onMounted(async () => {
  try {
    const res: any = await authApi.listTenants()
    tenants.value = res.data || []
    if (tenants.value.length) form.tenant_id = tenants.value[0].id
  } catch {}
})

async function handleRegister() {
  loading.value = true
  try {
    await auth.register(form)
    router.push('/')
  } catch (e: any) {
    ElMessage.error(e.message || t('register_failed'))
  } finally {
    loading.value = false
  }
}
</script>
