import { ref } from 'vue'

export function usePagination(fetchFn: (offset: number, limit: number) => Promise<{ data: any[]; total: number }>, defaultPageSize = 30) {
  const page = ref(1)
  const pageSize = ref(defaultPageSize)
  const total = ref(0)
  const items = ref<any[]>([])
  const loading = ref(false)

  async function load() {
    loading.value = true
    try {
      const result = await fetchFn((page.value - 1) * pageSize.value, pageSize.value) as any
      items.value = result.data || []
      total.value = result.total || 0
    } finally {
      loading.value = false
    }
  }

  function onPageChange(p: number) {
    page.value = p
    load()
  }

  return { page, pageSize, total, items, loading, load, onPageChange }
}
