<template>
  <div v-loading="loading">
    <div class="page-header">
      <h3 style="margin:0;font-size:14px">{{ t('cloud_title') }}</h3>
      <div style="display:flex;gap:8px">
        <el-button v-if="selectedIds.length" type="danger" size="small" @click="handleBatchTerminate">{{ t('batch_terminate') }} ({{ selectedIds.length }})</el-button>
        <el-button v-if="auth.isSuperAdmin" size="small" @click="openConfig">{{ t('cloud_config') }}</el-button>
        <el-button type="primary" @click="openLaunch">{{ t('launch_worker') }}</el-button>
      </div>
    </div>

    <!-- Stats -->
    <div class="stat-cards">
      <div class="stat-card"><div class="label">{{ t('total') }}</div><div class="value">{{ instances.length }}</div></div>
      <div class="stat-card green"><div class="label">{{ t('cloud_status_running') }}</div><div class="value">{{ instances.filter(i => i.status === 'RUNNING').length }}</div></div>
      <div class="stat-card orange"><div class="label">{{ t('cloud_status_other') }}</div><div class="value">{{ instances.filter(i => i.status !== 'RUNNING').length }}</div></div>
    </div>

    <!-- Config Card -->
    <el-card v-if="auth.isSuperAdmin && cloudConfig.region" shadow="never" style="background:#1e293b;border-color:#334155;margin-bottom:16px">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span style="color:#e2e8f0;font-size:14px">{{ t('cloud_config') }}</span>
          <el-button size="small" @click="openConfig">{{ t('edit_tool') }}</el-button>
        </div>
      </template>
      <div class="detail-grid">
        <dt>{{ t('provider') }}</dt><dd>Tencent Cloud</dd>
        <dt>{{ t('region') }}</dt><dd>{{ cloudConfig.region || '-' }}</dd>
        <dt>{{ t('zone') }}</dt><dd>{{ cloudConfig.zone || '-' }}</dd>
        <dt>{{ t('configured') }}</dt><dd>{{ cloudConfig.configured ? 'Yes' : 'No' }}</dd>
      </div>
    </el-card>

    <!-- Instances Table -->
    <el-table ref="tableRef" :data="instances" style="width:100%" @selection-change="onSelectionChange"
      :header-cell-style="{background:'#1e293b',color:'#94a3b8'}" :cell-style="{background:'#0f172a',color:'#e2e8f0'}" :default-sort="{prop:'created_time',order:'descending'}">
      <el-table-column type="selection" width="40" />
      <el-table-column prop="name" :label="t('th_name')" show-overflow-tooltip sortable />
      <el-table-column prop="instance_id" :label="t('th_instance_id')" show-overflow-tooltip sortable />
      <el-table-column prop="instance_type" :label="t('th_instance_type')" width="130" sortable />
      <el-table-column prop="public_ip" :label="t('th_public_ip')" width="150" sortable />
      <el-table-column :label="t('th_instance_status')" width="120" sortable prop="status">
        <template #default="{ row }"><el-tag :type="row.status === 'RUNNING' ? 'success' : 'info'" size="small">{{ row.status }}</el-tag></template>
      </el-table-column>
      <el-table-column prop="created_time" :label="t('th_created')" width="180" sortable />
      <el-table-column :label="t('th_actions')" width="80" fixed="right">
        <template #default="{ row }">
          <el-button type="danger" size="small" link @click="handleTerminate(row.instance_id)">{{ t('del') }}</el-button>
        </template>
      </el-table-column>
    </el-table>

    <div v-if="!instances.length && !loading" style="text-align:center;padding:40px;color:#64748b">{{ t('no_cloud_instances') }}</div>

    <!-- Launch Modal -->
    <el-dialog v-model="showLaunch" :title="t('launch_title')" width="460px">
      <el-form label-position="top">
        <el-form-item :label="t('region')">
          <el-select v-model="launchForm.region" :loading="launchRegionsLoading" :placeholder="t('select_region')" filterable style="width:100%" @change="onLaunchRegionChange">
            <el-option :label="`${t('default_region')} (${cloudConfig.region || '-'})`" value="" />
            <el-option v-for="r in launchRegions" :key="r.region" :label="`${r.region_name} (${r.region})`" :value="r.region" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('instance_name')"><el-input v-model="launchForm.name" /></el-form-item>
        <el-form-item :label="t('instance_type')">
          <el-select v-model="launchForm.instance_type" :loading="instanceTypesLoading" :placeholder="t('instance_type')" filterable style="width:100%">
            <el-option v-for="it in instanceTypes" :key="it.type" :label="`${it.type} (${it.cpu||'?'}C${it.memory||'?'}G${it.gpu?'+GPU':''})`" :value="it.type">
              <span>{{ it.type }}</span>
              <el-tag v-if="it.status === 'SELL'" type="success" size="small" style="margin-left:8px">{{ t('zone_available') }}</el-tag>
              <el-tag v-else-if="it.status === 'SOLD_OUT'" type="danger" size="small" style="margin-left:8px">{{ t('zone_sold_out') }}</el-tag>
              <span style="margin-left:8px;color:#94a3b8">{{ it.cpu||0 }}C {{ it.memory||0 }}G{{ it.gpu ? ' GPU:'+it.gpu : '' }}</span>
            </el-option>
          </el-select>
        </el-form-item>
        <el-form-item :label="t('launch_count')"><el-input-number v-model="launchForm.count" :min="1" :max="10" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showLaunch = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleLaunch" :loading="launching">{{ t('start_scan') }}</el-button>
      </template>
    </el-dialog>

    <!-- Config Modal -->
    <el-dialog v-model="showConfig" :title="t('cloud_config')" width="560px">
      <el-form label-position="top">
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item label="Secret ID"><el-input v-model="configForm.secret_id" @change="onCredentialsChange" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item label="Secret Key"><el-input v-model="configForm.secret_key" type="password" show-password @change="onCredentialsChange" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item :label="t('region')">
              <el-select v-model="configForm.region" :loading="regionsLoading" :placeholder="t('select_region')" filterable @change="onRegionChange" style="width:100%">
                <el-option v-for="r in regions" :key="r.region" :label="`${r.region_name} (${r.region})`" :value="r.region" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('zone')">
              <el-select v-model="configForm.zone" :loading="zonesLoading" :placeholder="t('select_zone')" filterable @change="onZoneChange" style="width:100%">
                <el-option v-for="z in zones" :key="z.zone" :label="`${z.zone_name} (${z.zone})`" :value="z.zone">
                  <span>{{ z.zone_name }} ({{ z.zone }})</span>
                  <el-tag v-if="z.instance_sale === 'SELL'" type="success" size="small" style="margin-left:8px">{{ t('zone_available') }}</el-tag>
                  <el-tag v-else-if="z.instance_sale === 'SOLD_OUT'" type="danger" size="small" style="margin-left:8px">{{ t('zone_sold_out') }}</el-tag>
                </el-option>
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item :label="t('instance_type')">
              <el-select v-model="configForm.instance_type" :loading="instanceTypesLoading" :placeholder="t('instance_type')" filterable style="width:100%">
                <el-option v-for="it in instanceTypes" :key="it.type" :label="`${it.type} (${it.cpu||'?'}C${it.memory||'?'}G${it.gpu?'+GPU':''})`" :value="it.type">
                  <span>{{ it.type }}</span>
                  <el-tag v-if="it.status === 'SELL'" type="success" size="small" style="margin-left:8px">{{ t('zone_available') }}</el-tag>
                  <el-tag v-else-if="it.status === 'SOLD_OUT'" type="danger" size="small" style="margin-left:8px">{{ t('zone_sold_out') }}</el-tag>
                  <span style="margin-left:8px;color:#94a3b8">{{ it.cpu||0 }}C {{ it.memory||0 }}G{{ it.gpu ? ' GPU:'+it.gpu : '' }}</span>
                </el-option>
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('image_id')">
              <el-select v-model="configForm.image_id" :loading="imagesLoading" :placeholder="t('image_id')" filterable style="width:100%">
                <el-option v-for="img in images" :key="img.image_id" :label="img.os_name || img.image_name" :value="img.image_id">
                  <span>{{ img.os_name || img.image_name }}</span>
                  <span style="margin-left:8px;color:#94a3b8">{{ img.image_id }}</span>
                </el-option>
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12">
            <el-form-item :label="t('vpc_id')">
              <el-select v-model="configForm.vpc_id" :loading="vpcsLoading" :placeholder="t('vpc_id')" filterable clearable @change="onVpcChange" style="width:100%">
                <el-option v-for="v in vpcs" :key="v.vpc_id" :label="`${v.vpc_name||v.vpc_id} (${v.cidr})`" :value="v.vpc_id">
                  <span>{{ v.vpc_name || v.vpc_id }}</span>
                  <el-tag v-if="v.is_default" type="info" size="small" style="margin-left:8px">Default</el-tag>
                  <span style="margin-left:8px;color:#94a3b8">{{ v.cidr }}</span>
                </el-option>
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="12">
            <el-form-item :label="t('subnet_id')">
              <el-select v-model="configForm.subnet_id" :loading="subnetsLoading" :placeholder="t('subnet_id')" filterable clearable style="width:100%">
                <el-option v-for="s in subnets" :key="s.subnet_id" :label="`${s.subnet_name||s.subnet_id} (${s.cidr})`" :value="s.subnet_id">
                  <span>{{ s.subnet_name || s.subnet_id }}</span>
                  <span style="margin-left:8px;color:#94a3b8">{{ s.zone }} | {{ s.cidr }}</span>
                </el-option>
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item :label="t('spot_price')"><el-input v-model="configForm.spot_max_price" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showConfig = false">{{ t('cancel') }}</el-button>
        <el-button type="primary" @click="handleSaveConfig">{{ t('save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import { cloudApi } from '@/api/cloud'
import { ElMessage, ElMessageBox } from 'element-plus'

const { t } = useI18n()
const auth = useAuthStore()
const loading = ref(false)
const instances = ref<any[]>([])
const cloudConfig = ref<any>({})
const showLaunch = ref(false)
const showConfig = ref(false)
const launching = ref(false)
const selectedIds = ref<string[]>([])
const tableRef = ref()
const launchForm = reactive({ name: 'vuln-worker', instance_type: '', count: 1, region: '' })
const launchRegions = ref<any[]>([])
const launchRegionsLoading = ref(false)
const configForm = reactive({ secret_id: '', secret_key: '', region: '', zone: '', image_id: '', instance_type: '', vpc_id: '', subnet_id: '', spot_max_price: '' })
const regions = ref<any[]>([])
const zones = ref<any[]>([])
const instanceTypes = ref<any[]>([])
const images = ref<any[]>([])
const vpcs = ref<any[]>([])
const subnets = ref<any[]>([])
const regionsLoading = ref(false)
const zonesLoading = ref(false)
const instanceTypesLoading = ref(false)
const imagesLoading = ref(false)
const vpcsLoading = ref(false)
const subnetsLoading = ref(false)

function unwrap(res: any): any[] {
  return Array.isArray(res) ? res : (res.data || [])
}

function currentRegion(form?: { region: string }): string {
  const r = form ? form.region : configForm.region
  return r || cloudConfig.value.region || ''
}

async function load() {
  loading.value = true
  try {
    const [instRes, cfgRes]: any[] = await Promise.all([
      cloudApi.listInstances().catch(() => ({ data: [] })),
      auth.isSuperAdmin ? cloudApi.getConfig().catch(() => ({})) : Promise.resolve({}),
    ])
    instances.value = instRes.data || []
    if (auth.isSuperAdmin && cfgRes) {
      cloudConfig.value = cfgRes
    }
  } finally { loading.value = false }
}

function onSelectionChange(rows: any[]) {
  selectedIds.value = rows.map((r: any) => r.instance_id)
}

function openLaunch() {
  launchForm.instance_type = cloudConfig.value.instance_type || ''
  launchForm.region = ''
  showLaunch.value = true
  if (launchRegions.value.length === 0) {
    loadLaunchRegions()
  }
  loadInstanceTypes(cloudConfig.value.region, cloudConfig.value.zone)
}

function onLaunchRegionChange() {
  launchForm.instance_type = ''
  if (launchForm.region) {
    loadInstanceTypes(launchForm.region, '')
  } else {
    loadInstanceTypes(cloudConfig.value.region, cloudConfig.value.zone)
  }
}

async function loadLaunchRegions() {
  launchRegionsLoading.value = true
  try {
    launchRegions.value = unwrap(await cloudApi.listRegions())
  } catch { launchRegions.value = [] }
  finally { launchRegionsLoading.value = false }
}

function openConfig() {
  const cfg = cloudConfig.value || {}
  configForm.secret_id = cfg.secret_id || ''
  configForm.secret_key = cfg.secret_key || ''
  configForm.region = cfg.region || ''
  configForm.zone = cfg.zone || ''
  configForm.image_id = cfg.image_id || ''
  configForm.instance_type = cfg.instance_type || ''
  configForm.vpc_id = cfg.vpc_id || ''
  configForm.subnet_id = cfg.subnet_id || ''
  configForm.spot_max_price = cfg.spot_max_price || ''
  showConfig.value = true
  if (configForm.secret_id && configForm.secret_key) {
    loadRegions()
    if (configForm.region) {
      loadZones()
      loadInstanceTypes(configForm.region, configForm.zone)
      loadImages(configForm.region)
      loadVPCs(configForm.region)
      if (configForm.vpc_id) loadSubnets(configForm.region, configForm.vpc_id)
    }
  }
}

function onCredentialsChange() {
  regions.value = []
  zones.value = []
  instanceTypes.value = []
  images.value = []
  vpcs.value = []
  subnets.value = []
  configForm.region = ''
  configForm.zone = ''
  configForm.image_id = ''
  configForm.instance_type = ''
  configForm.vpc_id = ''
  configForm.subnet_id = ''
  if (configForm.secret_id && configForm.secret_key) {
    loadRegions()
  }
}

function onRegionChange() {
  configForm.zone = ''
  configForm.image_id = ''
  configForm.instance_type = ''
  configForm.vpc_id = ''
  configForm.subnet_id = ''
  zones.value = []
  instanceTypes.value = []
  images.value = []
  vpcs.value = []
  subnets.value = []
  if (configForm.region) {
    loadZones()
    loadInstanceTypes(configForm.region, '')
    loadImages(configForm.region)
    loadVPCs(configForm.region)
  }
}

function onZoneChange() {
  configForm.instance_type = ''
  instanceTypes.value = []
  if (configForm.region && configForm.zone) {
    loadInstanceTypes(configForm.region, configForm.zone)
  }
}

function onVpcChange() {
  configForm.subnet_id = ''
  subnets.value = []
  if (configForm.vpc_id && configForm.region) {
    loadSubnets(configForm.region, configForm.vpc_id)
  }
}

async function loadRegions() {
  regionsLoading.value = true
  try { regions.value = unwrap(await cloudApi.listRegions()) }
  catch { regions.value = [] }
  finally { regionsLoading.value = false }
}

async function loadZones() {
  zonesLoading.value = true
  try { zones.value = unwrap(await cloudApi.listZones(configForm.region, configForm.instance_type)) }
  catch { zones.value = [] }
  finally { zonesLoading.value = false }
}

async function loadInstanceTypes(region: string, zone: string) {
  instanceTypesLoading.value = true
  try { instanceTypes.value = unwrap(await cloudApi.listInstanceTypes(region, zone)) }
  catch { instanceTypes.value = [] }
  finally { instanceTypesLoading.value = false }
}

async function loadImages(region: string) {
  imagesLoading.value = true
  try { images.value = unwrap(await cloudApi.listImages(region)) }
  catch { images.value = [] }
  finally { imagesLoading.value = false }
}

async function loadVPCs(region: string) {
  vpcsLoading.value = true
  try { vpcs.value = unwrap(await cloudApi.listVPCs(region)) }
  catch { vpcs.value = [] }
  finally { vpcsLoading.value = false }
}

async function loadSubnets(region: string, vpcId: string) {
  subnetsLoading.value = true
  try { subnets.value = unwrap(await cloudApi.listSubnets(region, vpcId)) }
  catch { subnets.value = [] }
  finally { subnetsLoading.value = false }
}

async function handleLaunch() {
  launching.value = true
  try {
    await cloudApi.launchWorker(launchForm)
    ElMessage.success(t('launch_success'))
    showLaunch.value = false
    load()
  } catch (e: any) { ElMessage.error(e.message) } finally { launching.value = false }
}

async function handleTerminate(id: string) {
  try {
    await ElMessageBox.confirm(t('terminate_confirm'), { type: 'warning' })
    await cloudApi.destroyWorker(id)
    ElMessage.success(t('terminated'))
    load()
  } catch {}
}

async function handleBatchTerminate() {
  if (!selectedIds.value.length) return
  try {
    await ElMessageBox.confirm(t('batch_terminate_confirm', { n: selectedIds.value.length }), { type: 'warning' })
    await cloudApi.destroyWorkersBatch(selectedIds.value)
    ElMessage.success(t('terminated'))
    selectedIds.value = []
    load()
  } catch {}
}

async function handleSaveConfig() {
  try {
    await cloudApi.updateConfig(configForm)
    ElMessage.success(t('save'))
    showConfig.value = false
    load()
  } catch (e: any) { ElMessage.error(e.message) }
}

onMounted(load)
useAutoRefresh(load)
</script>
