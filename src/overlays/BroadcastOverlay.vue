<script setup lang="ts">
import { BellRing, X } from 'lucide-vue-next'
import { stewardApi, type BroadcastNoticeState } from '@/lib/steward'

defineProps<{
  notice: BroadcastNoticeState
}>()

async function dismiss() {
  try {
    await stewardApi.dismissBroadcast()
  } catch {
    // Ignore outside Tauri
  }
}
</script>

<template>
  <div class="flex min-h-screen items-start justify-center p-4">
    <div
      class="steward-card flex w-full max-w-2xl items-start justify-between gap-4 border-l-4 border-l-[var(--home-primary)] p-4 shadow-xl"
    >
      <div class="flex items-start gap-3">
        <div class="mt-0.5 rounded-lg bg-blue-500/15 p-2 text-[var(--home-primary)]">
          <BellRing class="h-5 w-5" />
        </div>
        <div>
          <div class="text-sm font-bold">{{ notice.title }}</div>
          <p class="mt-1 whitespace-pre-line text-sm text-[hsl(var(--muted-foreground))]">
            {{ notice.message }}
          </p>
        </div>
      </div>

      <button type="button" class="steward-btn shrink-0 text-xs" @click="dismiss">
        <X class="h-3.5 w-3.5" /> 关闭
      </button>
    </div>
  </div>
</template>
