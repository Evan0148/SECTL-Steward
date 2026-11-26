<script setup lang="ts">
import { Lock, ShieldCheck } from 'lucide-vue-next'
import { ref } from 'vue'
import { stewardApi, type LockOverlayState } from '@/lib/steward'

defineProps<{
  lockState: LockOverlayState
  siteName?: string | null
  boundClassLabel?: string | null
}>()

const pin = ref('')
const errMsg = ref('')
const busy = ref(false)

async function submitPin() {
  busy.value = true
  errMsg.value = ''
  try {
    const ok = await stewardApi.verifyAdminPinAndUnlock(pin.value)
    if (!ok) {
      errMsg.value = '管理员 PIN 不正确，请重试'
    }
  } catch (err) {
    errMsg.value = String(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="fixed inset-0 flex flex-col items-center justify-center bg-[#050505]/95 p-6 text-[#faf6ed]">
    <div class="w-full max-w-md rounded-2xl border border-white/15 bg-[#0e0f12] p-7 shadow-2xl">
      <div class="flex items-center gap-3">
        <div class="rounded-xl bg-blue-600/20 p-3 text-blue-400">
          <Lock class="h-6 w-6" />
        </div>
        <div>
          <div class="font-mono text-xs uppercase tracking-widest text-white/60">
            SECTL STEWARD · 课堂锁定中
          </div>
          <h1 class="text-xl font-bold">当前大屏已被管理员暂时锁定</h1>
        </div>
      </div>

      <p class="mt-4 rounded-lg border border-white/10 bg-white/5 px-3.5 py-2.5 text-sm text-white/85">
        {{ lockState.reason || '请等待教师或集控管理员解除锁定；断网情况下可使用本机应急 PIN 解锁。' }}
      </p>

      <div class="mt-4 flex items-center justify-between font-mono text-xs text-white/55">
        <span>{{ siteName || '未命名地点' }} · {{ boundClassLabel || '未绑定班级' }}</span>
        <span v-if="lockState.durationSeconds">限时 {{ lockState.durationSeconds }}s</span>
      </div>

      <form class="mt-5 space-y-3" @submit.prevent="submitPin">
        <input
          v-model="pin"
          type="password"
          class="w-full rounded-lg border border-white/20 bg-black/50 px-3.5 py-2.5 font-mono text-sm text-white placeholder:text-white/40 focus:outline-none focus:border-blue-500"
          placeholder="输入本地管理员应急解锁 PIN"
        />
        <div v-if="errMsg" class="text-xs text-red-400">{{ errMsg }}</div>
        <button
          type="submit"
          class="flex w-full items-center justify-center gap-2 rounded-lg bg-[#faf6ed] px-4 py-2.5 text-sm font-semibold text-[#050505] hover:opacity-90 disabled:opacity-50"
          :disabled="busy"
        >
          <ShieldCheck class="h-4 w-4" /> 使用应急 PIN 解锁
        </button>
      </form>
    </div>
  </div>
</template>
