<script setup lang="ts">
import { AlertTriangle, XCircle } from 'lucide-vue-next'
import { computed, ref } from 'vue'
import { stewardApi, type PowerCountdownState } from '@/lib/steward'

const props = defineProps<{
  countdown: PowerCountdownState
}>()

const cancelling = ref(false)
const actionLabel = computed(() =>
  props.countdown.action === 'reboot' ? '即将重启计算机' : '即将关闭计算机',
)

async function handleCancel() {
  cancelling.value = true
  try {
    await stewardApi.cancelPowerCountdown()
  } finally {
    cancelling.value = false
  }
}
</script>

<template>
  <div class="flex min-h-screen items-start justify-center p-4">
    <div
      class="flex w-full max-w-xl items-center justify-between gap-4 rounded-xl border-2 border-amber-500 bg-[#0d1117] px-5 py-4 text-white shadow-2xl"
    >
      <div class="flex items-center gap-3.5">
        <div class="rounded-lg bg-amber-500/20 p-2.5 text-amber-400">
          <AlertTriangle class="h-6 w-6" />
        </div>
        <div>
          <div class="flex items-center gap-2">
            <span class="text-base font-bold">{{ actionLabel }}</span>
            <span class="rounded bg-amber-500 px-2 py-0.5 font-mono text-sm font-bold text-black">
              {{ countdown.remainingSeconds }}s
            </span>
          </div>
          <p class="mt-0.5 text-xs text-white/75">
            {{ countdown.reason || 'SECTL 集控中心下发了远程电源计划，正在教学可点击右侧立即取消。' }}
          </p>
        </div>
      </div>

      <button
        type="button"
        class="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-red-600 px-4 py-2.5 text-sm font-bold text-white shadow hover:bg-red-500"
        :disabled="cancelling"
        @click="handleCancel"
      >
        <XCircle class="h-4 w-4" /> 立即取消
      </button>
    </div>
  </div>
</template>
