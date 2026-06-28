<template>
  <div>
    <h3 style="text-align:center;margin:0 0 24px;color:#e2e8f0">{{ t('login_title') }}</h3>
    <el-form @submit.prevent="handleLogin" label-position="top">
      <el-form-item :label="t('username')">
        <el-input v-model="form.username" :placeholder="t('username')" size="large" />
      </el-form-item>
      <el-form-item :label="t('password')">
        <el-input v-model="form.password" type="password" :placeholder="t('password')" size="large" show-password @keyup.enter="handleLogin" />
      </el-form-item>
      <el-button type="primary" size="large" style="width:100%;margin-top:8px" :loading="loading" @click="handleLogin">
        {{ t('login_btn') }}
      </el-button>
    </el-form>
    <div style="text-align:center;margin-top:16px">
      <span style="color:#64748b;font-size:13px">{{ t('no_account') }}</span>
      <router-link to="/register" style="color:#3b82f6;font-size:13px;text-decoration:none">{{ t('go_register') }}</router-link>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { ElMessage } from 'element-plus'

const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(false)
const form = reactive({ username: '', password: '' })

async function handleLogin() {
  if (!form.username || !form.password) return
  loading.value = true
  try {
    await auth.login(form.username, form.password)
    router.push('/')
  } catch (e: any) {
    ElMessage.error(e.message || t('login_failed'))
  } finally {
    loading.value = false
  }
}
</script>
