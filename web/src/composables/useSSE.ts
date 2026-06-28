import { ref, onMounted, onUnmounted } from 'vue'

export interface SSEEvent {
  type: string
  data: any
}

export function useSSE() {
  const connected = ref(false)
  const lastEvent = ref<SSEEvent | null>(null)
  const error = ref<string | null>(null)
  let source: EventSource | null = null
  const listeners: Record<string, ((data: any) => void)[]> = {}

  function connect() {
    const token = localStorage.getItem('vuln_token')
    if (!token) {
      error.value = 'No auth token'
      return
    }

    try {
      source = new EventSource(`/api/v1/events/stream?token=${token}`)

      source.onopen = () => {
        connected.value = true
        error.value = null
      }

      // Listen for specific event types
      const eventTypes = ['task.completed', 'task.failed', 'vuln.found', 'connected']
      eventTypes.forEach(type => {
        source!.addEventListener(type, (e: MessageEvent) => {
          try {
            const data = JSON.parse(e.data)
            lastEvent.value = { type, data }
            // Notify registered listeners
            if (listeners[type]) {
              listeners[type].forEach(cb => cb(data))
            }
            // Notify wildcard listeners
            if (listeners['*']) {
              listeners['*'].forEach(cb => cb({ type, data }))
            }
          } catch (err) {
            console.error('SSE parse error:', err)
          }
        })
      })

      source.onerror = () => {
        connected.value = false
        error.value = 'Connection lost'
        // Auto-reconnect after 5 seconds
        setTimeout(() => {
          if (source?.readyState === EventSource.CLOSED) {
            connect()
          }
        }, 5000)
      }
    } catch (err) {
      error.value = 'Failed to connect'
    }
  }

  function disconnect() {
    if (source) {
      source.close()
      source = null
    }
    connected.value = false
  }

  function on(eventType: string, callback: (data: any) => void) {
    if (!listeners[eventType]) {
      listeners[eventType] = []
    }
    listeners[eventType].push(callback)
  }

  function off(eventType: string, callback: (data: any) => void) {
    if (listeners[eventType]) {
      listeners[eventType] = listeners[eventType].filter(cb => cb !== callback)
    }
  }

  onMounted(connect)
  onUnmounted(disconnect)

  return { connected, lastEvent, error, on, off, connect, disconnect }
}
