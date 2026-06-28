<template>
  <div style="display:flex;min-height:100vh">
    <!-- Sidebar -->
    <el-menu
      :default-active="route.path"
      :collapse="sidebarCollapsed"
      router
      background-color="#0f172a"
      text-color="#94a3b8"
      active-text-color="#3b82f6"
      style="width:220px;border-right:1px solid #1e293b;flex-shrink:0;overflow-y:auto"
    >
      <div style="padding:20px 16px 10px;text-align:center">
        <div style="font-size:18px;font-weight:700;color:#3b82f6">Vuln</div>
        <div style="font-size:11px;color:#64748b;margin-top:2px">Platform v1.0</div>
      </div>
      <el-menu-item index="/">
        <el-icon><Monitor /></el-icon>
        <span>{{ t('nav_dashboard') }}</span>
      </el-menu-item>
      <el-menu-item index="/assets">
        <el-icon><Collection /></el-icon>
        <span>{{ t('nav_assets') }}</span>
      </el-menu-item>
      <el-menu-item index="/projects">
        <el-icon><FolderOpened /></el-icon>
        <span>{{ t('nav_projects') }}</span>
      </el-menu-item>
      <el-menu-item index="/scans">
        <el-icon><Aim /></el-icon>
        <span>{{ t('nav_scans') }}</span>
      </el-menu-item>
      <el-menu-item index="/vulns">
        <el-icon><Warning /></el-icon>
        <span>{{ t('nav_vulns') }}</span>
      </el-menu-item>
      <el-menu-item index="/tools">
        <el-icon><SetUp /></el-icon>
        <span>{{ t('nav_tools') }}</span>
      </el-menu-item>
      <el-menu-item index="/nodes">
        <el-icon><Cpu /></el-icon>
        <span>{{ t('nav_nodes') }}</span>
      </el-menu-item>
      <el-menu-item index="/cloud">
        <el-icon><Cloudy /></el-icon>
        <span>{{ t('nav_cloud') }}</span>
      </el-menu-item>
      <el-menu-item index="/observer">
        <el-icon><View /></el-icon>
        <span>{{ t('nav_observer') }}</span>
      </el-menu-item>
      <el-menu-item v-if="auth.isSuperAdmin" index="/tenants">
        <el-icon><OfficeBuilding /></el-icon>
        <span>{{ t('nav_tenants') }}</span>
      </el-menu-item>
    </el-menu>

    <!-- Main content -->
    <div style="flex:1;display:flex;flex-direction:column;overflow:hidden">
      <!-- Topbar -->
      <div style="display:flex;align-items:center;justify-content:space-between;padding:0 24px;height:56px;border-bottom:1px solid #334155;background:#0f172a;flex-shrink:0">
        <div style="display:flex;align-items:center;gap:12px">
          <h3 style="margin:0;font-size:16px;color:#e2e8f0">{{ pageTitle }}</h3>
        </div>
        <div style="display:flex;align-items:center;gap:12px">
          <el-button-group>
            <el-button :type="app.lang === 'zh' ? 'primary' : 'default'" size="small" @click="app.setLang('zh')">中</el-button>
            <el-button :type="app.lang === 'en' ? 'primary' : 'default'" size="small" @click="app.setLang('en')">EN</el-button>
          </el-button-group>
          <el-button :icon="Refresh" size="small" @click="refreshPage" circle />
          <el-dropdown @command="handleUserCommand">
            <span style="color:#94a3b8;font-size:13px;cursor:pointer;display:flex;align-items:center;gap:4px">
              {{ auth.user?.username }} <el-icon><ArrowDown /></el-icon>
            </span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="password">{{ t('change_password') }}</el-dropdown-item>
                <el-dropdown-item command="logout" divided>{{ t('logout') }}</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>

          <!-- Change Password Dialog -->
          <el-dialog v-model="showChangePwd" :title="t('change_password')" width="400px">
            <el-form label-position="top">
              <el-form-item :label="t('old_password')">
                <el-input v-model="pwdForm.old_password" type="password" show-password />
              </el-form-item>
              <el-form-item :label="t('new_password')">
                <el-input v-model="pwdForm.new_password" type="password" show-password />
              </el-form-item>
              <el-form-item :label="t('confirm_password')">
                <el-input v-model="pwdForm.confirm_password" type="password" show-password />
              </el-form-item>
            </el-form>
            <template #footer>
              <el-button @click="showChangePwd = false">{{ t('cancel') }}</el-button>
              <el-button type="primary" @click="handleChangePassword" :loading="pwdLoading">{{ t('save') }}</el-button>
            </template>
          </el-dialog>
        </div>
      </div>
      <!-- Content -->
      <div style="flex:1;padding:20px 24px;overflow-y:auto">
        <router-view />
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, reactive } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { Refresh, ArrowDown } from '@element-plus/icons-vue'
import { useAuthStore } from '@/stores/auth'
import { useAppStore } from '@/stores/app'
import { ElMessage } from 'element-plus'
import client from '@/api/client'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()
const auth = useAuthStore()
const app = useAppStore()

const sidebarCollapsed = false
const showChangePwd = ref(false)
const pwdLoading = ref(false)
const pwdForm = reactive({ old_password: '', new_password: '', confirm_password: '' })

const pageTitles: Record<string, string> = {
  '/': 'nav_dashboard', '/assets': 'nav_assets', '/scans': 'nav_scans',
  '/vulns': 'nav_vulns', '/tools': 'nav_tools', '/nodes': 'nav_nodes',
  '/cloud': 'nav_cloud', '/projects': 'nav_projects', '/observer': 'nav_observer',
  '/tenants': 'nav_tenants',
}

const pageTitle = computed(() => {
  const key = pageTitles[route.path]
  if (route.name === 'node-detail') return t('node_detail')
  return key ? t(key) : ''
})

function refreshPage() {
  router.go(0)
}

function handleUserCommand(cmd: string) {
  if (cmd === 'logout') {
    auth.logout()
    router.push('/login')
    ElMessage.success(t('logout'))
  } else if (cmd === 'password') {
    pwdForm.old_password = ''
    pwdForm.new_password = ''
    pwdForm.confirm_password = ''
    showChangePwd.value = true
  }
}

async function handleChangePassword() {
  if (!pwdForm.old_password || !pwdForm.new_password) return
  if (pwdForm.new_password.length < 6) {
    ElMessage.warning(t('password_min_length'))
    return
  }
  if (pwdForm.new_password !== pwdForm.confirm_password) {
    ElMessage.warning(t('password_mismatch'))
    return
  }
  pwdLoading.value = true
  try {
    await client.put('/auth/password', {
      old_password: pwdForm.old_password,
      new_password: pwdForm.new_password,
    })
    ElMessage.success(t('password_changed'))
    showChangePwd.value = false
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    pwdLoading.value = false
  }
}
</script>
