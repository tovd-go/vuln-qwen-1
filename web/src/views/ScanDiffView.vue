<template>
  <div class="scan-diff-view">
    <el-card class="diff-selector">
      <template #header>
        <span>Scan Result Comparison</span>
      </template>
      <el-form :inline="true">
        <el-form-item label="Baseline Scan">
          <el-select v-model="baselineId" placeholder="Select baseline scan" filterable style="width: 280px">
            <el-option v-for="scan in scans" :key="scan.id" :label="scan.name || scan.id" :value="scan.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="Compare With">
          <el-select v-model="compareId" placeholder="Select comparison scan" filterable style="width: 280px">
            <el-option v-for="scan in scans" :key="scan.id" :label="scan.name || scan.id" :value="scan.id" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="compare" :loading="loading" :disabled="!baselineId || !compareId">
            Compare
          </el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <div v-if="result" class="diff-results">
      <el-row :gutter="20" class="summary-row">
        <el-col :span="8">
          <el-card shadow="hover" class="summary-card new">
            <div class="count">{{ result.summary.new_count }}</div>
            <div class="label">New Vulnerabilities</div>
          </el-card>
        </el-col>
        <el-col :span="8">
          <el-card shadow="hover" class="summary-card resolved">
            <div class="count">{{ result.summary.resolved_count }}</div>
            <div class="label">Resolved</div>
          </el-card>
        </el-col>
        <el-col :span="8">
          <el-card shadow="hover" class="summary-card unchanged">
            <div class="count">{{ result.summary.unchanged_count }}</div>
            <div class="label">Unchanged</div>
          </el-card>
        </el-col>
      </el-row>

      <el-tabs v-model="activeTab">
        <el-tab-pane :label="`New (${result.new?.length || 0})`" name="new">
          <el-table :data="result.new" stripe>
            <el-table-column prop="name" label="Vulnerability" />
            <el-table-column prop="severity" label="Severity" width="120">
              <template #default="{ row }">
                <el-tag :type="severityType(row.severity)">{{ row.severity }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="matched_at" label="Location" />
            <el-table-column prop="template_id" label="Template" />
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="`Resolved (${result.resolved?.length || 0})`" name="resolved">
          <el-table :data="result.resolved" stripe>
            <el-table-column prop="name" label="Vulnerability" />
            <el-table-column prop="severity" label="Severity" width="120">
              <template #default="{ row }">
                <el-tag :type="severityType(row.severity)">{{ row.severity }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="matched_at" label="Location" />
            <el-table-column prop="template_id" label="Template" />
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="`Unchanged (${result.unchanged?.length || 0})`" name="unchanged">
          <el-table :data="result.unchanged" stripe>
            <el-table-column prop="name" label="Vulnerability" />
            <el-table-column prop="severity" label="Severity" width="120">
              <template #default="{ row }">
                <el-tag :type="severityType(row.severity)">{{ row.severity }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="matched_at" label="Location" />
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { diffApi, type DiffResult } from '../api/diff'
import { scanApi } from '../api/scans'

const baselineId = ref('')
const compareId = ref('')
const loading = ref(false)
const result = ref<DiffResult | null>(null)
const activeTab = ref('new')
const scans = ref<any[]>([])

onMounted(async () => {
  try {
    const res = await scanApi.list({ limit: 100, status: 'completed' })
    scans.value = res.data?.data || []
  } catch (e) {
    console.error('Failed to load scans', e)
  }
})

async function compare() {
  if (!baselineId.value || !compareId.value) return
  loading.value = true
  try {
    const res = await diffApi.compare(baselineId.value, compareId.value)
    result.value = res.data
  } catch (e) {
    console.error('Comparison failed', e)
  } finally {
    loading.value = false
  }
}

function severityType(severity: string): string {
  const map: Record<string, string> = {
    critical: 'danger',
    high: 'warning',
    medium: '',
    low: 'info',
    info: 'info'
  }
  return map[severity] || ''
}
</script>

<style scoped>
.scan-diff-view {
  padding: 20px;
}
.diff-selector {
  margin-bottom: 20px;
}
.summary-row {
  margin-bottom: 20px;
}
.summary-card {
  text-align: center;
}
.summary-card .count {
  font-size: 2em;
  font-weight: bold;
}
.summary-card.new .count { color: #67c23a; }
.summary-card.resolved .count { color: #f56c6c; }
.summary-card.unchanged .count { color: #909399; }
.summary-card .label {
  font-size: 0.9em;
  color: #606266;
  margin-top: 5px;
}
</style>
