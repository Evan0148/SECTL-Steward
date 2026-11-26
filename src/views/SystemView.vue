<script setup lang="ts">
import { BellRing, Lock, MonitorOff, Moon, Power, Shield, Sun } from 'lucide-vue-next'
import { ref } from 'vue'
import { stewardApi, type StewardSnapshot, type ThemeMode } from '@/lib/steward'

defineProps<{
  snapshot: StewardSnapshot
}>()

const emit = defineEmits<{
  updated: [next: StewardSnapshot]
  toast: [text: string, isError?: boolean]
}>()

const adminPinInput = ref('')
const busy = ref(false)

async function toggleAutostart(enabled: boolean) {
  busy.value = true
  try {
    const next = await stewardApi.setAutostart(enabled)
    emit('updated', next)
    emit('toast', enabled ? '已开启随 Windows 登录自动后台启动' : '已关闭开机自启')
  } catch (err) {
    emit('toast', String(err), true)
  } finally {
    busy.value = false
  }
}

async function selectTheme(theme: ThemeMode) {
  busy.value = true
  try {
    const next = await stewardApi.setTheme(theme)
    emit('updated', next)
  } catch (err) {
    emit('toast', String(err), true)
  } finally {
    busy.value = false
  }
}

async function savePin() {
  busy.value = true
  try {
    const next = await stewardApi.setAdminPin(adminPinInput.value)
    adminPinInput.value = ''
    emit('updated', next)
    emit('toast', '本地管理员应急解锁 PIN 已加密保存')
  } catch (err) {
    emit('toast', String(err), true)
  } finally {
    busy.value = false
  }
}

async function triggerScreenOff() {
  try {
    await stewardApi.triggerScreenOff()
    emit('toast', '已发送异步显示器熄屏指令')
  } catch (err) {
    emit('toast', String(err), true)
  }
}

async function previewOverlay(kind: 'broadcast' | 'lock' | 'power') {
  try {
    await stewardApi.previewOverlay(kind)
  } catch (err) {
    emit('toast', String(err), true)
  }
}
</script>

<template>
  <div class="space-y-5">
    <div>
      <div class="text-xs font-mono uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
        GUARD & SECURITY / 电源策略与本地安全
      </div>
      <h1 class="mt-1 text-2xl font-bold tracking-tight">守护设置与应急保护</h1>
    </div>

    <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <div class="steward-card space-y-4 p-5">
        <div class="flex items-center justify-between gap-4">
          <div>
            <div class="text-sm font-semibold">开机登录自动启动（后台托盘驻留）</div>
            <p class="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              默认关闭；开启后以 `--background` 启动并仅驻留约 10MB 后台守护，关闭主窗体即销毁 WebView 释放内存。
            </p>
          </div>
          <button
            type="button"
            class="steward-btn shrink-0"
            :class="{ 'steward-btn-primary': snapshot.autostart }"
            :disabled="busy"
            @click="toggleAutostart(!snapshot.autostart)"
          >
            {{ snapshot.autostart ? '已启用' : '未启用' }}
          </button>
        </div>

        <div class="border-t border-[var(--home-border)] pt-4">
          <div class="text-sm font-semibold">主题外观（与 sectl.cn 一致）</div>
          <div class="mt-2.5 flex gap-2">
            <button
              type="button"
              class="steward-btn text-xs"
              :class="{ 'steward-btn-primary': snapshot.theme === 'auto' }"
              @click="selectTheme('auto')"
            >
              跟随系统
            </button>
            <button
              type="button"
              class="steward-btn text-xs"
              :class="{ 'steward-btn-primary': snapshot.theme === 'light' }"
              @click="selectTheme('light')"
            >
              <Sun class="h-3.5 w-3.5" /> SECTL 浅色
            </button>
            <button
              type="button"
              class="steward-btn text-xs"
              :class="{ 'steward-btn-primary': snapshot.theme === 'dark' }"
              @click="selectTheme('dark')"
            >
              <Moon class="h-3.5 w-3.5" /> 暗黑磨砂
            </button>
          </div>
        </div>
      </div>

      <div class="steward-card space-y-3 p-5">
        <div class="flex items-center gap-2 text-sm font-semibold">
          <Shield class="h-4 w-4 text-[var(--home-primary)]" />
          本地管理员应急解锁 PIN（PBKDF2-SHA256）
        </div>
        <p class="text-xs text-[hsl(var(--muted-foreground))]">
          当集控下发「锁屏幕布」且教室遭遇断网时，本机始终允许通过此处配置的 4–32 位应急 PIN 立即解锁，避免课堂卡死。
        </p>
        <div class="flex gap-2">
          <input
            v-model="adminPinInput"
            type="password"
            class="steward-input font-mono"
            placeholder="输入 4~32 位应急 PIN"
          />
          <button
            type="button"
            class="steward-btn steward-btn-primary shrink-0"
            :disabled="busy || adminPinInput.trim().length < 4"
            @click="savePin"
          >
            保存 PIN
          </button>
        </div>
        <div class="font-mono text-xs text-[hsl(var(--muted-foreground))]">
          当前状态：{{ snapshot.hasAdminPin ? '已设置 PBKDF2 散列密钥' : '尚未设置' }}
        </div>
      </div>
    </div>

    <div class="steward-card space-y-3 p-5">
      <div class="text-sm font-semibold">浮层演练与安全动作自测</div>
      <p class="text-xs text-[hsl(var(--muted-foreground))]">
        在不真实关机的前提下演练全屏公告条、应急锁屏与关机倒计时取消条的现场视觉效果。
      </p>
      <div class="flex flex-wrap gap-2.5">
        <button type="button" class="steward-btn" @click="previewOverlay('broadcast')">
          <BellRing class="h-3.5 w-3.5 text-[var(--home-primary)]" /> 预览公告横幅
        </button>
        <button type="button" class="steward-btn" @click="previewOverlay('lock')">
          <Lock class="h-3.5 w-3.5 text-[var(--home-primary)]" /> 预览锁屏幕布
        </button>
        <button type="button" class="steward-btn" @click="previewOverlay('power')">
          <Power class="h-3.5 w-3.5 text-amber-500" /> 模拟 30s 关机倒计时
        </button>
        <button type="button" class="steward-btn" @click="triggerScreenOff">
          <MonitorOff class="h-3.5 w-3.5" /> 立即熄屏测试
        </button>
      </div>
    </div>
  </div>
</template>
