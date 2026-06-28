import { defineStore } from 'pinia'
import { ref, computed } from 'vue'

export const useAppStore = defineStore('app', () => {
  const lang = ref(localStorage.getItem('vuln_lang') || 'zh')
  const isZh = computed(() => lang.value === 'zh')

  function setLang(l: string) {
    lang.value = l
    localStorage.setItem('vuln_lang', l)
  }

  return { lang, isZh, setLang }
})
