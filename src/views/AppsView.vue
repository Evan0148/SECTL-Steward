<script setup lang="ts">
import { CheckCircle2, ExternalLink, Layers, Play, Terminal } from 'lucide-vue-next'
import { ref } from 'vue'
import { stewardApi, type AppTarget, type StewardSnapshot } from '@/lib/steward'

defineProps<{
  snapshot: StewardSnapshot
}>()

const emit = defineEmits<{
  toast: [text: string, isError?: boolean]
}>()

const busyTarget = ref<AppTarget | null>(null)

async function handleLaunch(target: AppTarget) {
  busyTarget.value = target
  try {
    const msg = await stewardApi.launchApp(target)
    emit('toast', msg)
  } catch (err) {
    emit('toast', String(err), true)
  } finally {
    busyTarget.value = null
  }
}
</script>

<template>
  <div class="space-y-5">
    <div>
      <div class="text-xs font-mono uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
        APPS & IPC / 兄弟应用与协同联动
      </div>
      <h1 class="mt-1 text-2xl font-bold tracking-tight">安全启动白名单与本地管道</h1>
    </div>

    <div class="grid grid-cols-1 gap-4 md:grid-cols-3">
      <div v-for="app in snapshot.apps" :key="app.target" class="steward-card flex flex-col justify-between p-5">
        <div>
          <div class="flex items-center justify-between">
            <span class="rounded bg-[hsl(var(--muted))] px-2 py-0.5 font-mono text-[11px]">
              {{ app.target }}
            </span>
            <span
              class="inline-flex items-center gap-1 text-xs font-medium"
              :class="app.installed ? 'text-emerald-600 dark:text-emerald-400' : 'text-[hsl(var(--muted-foreground))]'"
            >
              <CheckCircle2 v-if="app.installed" class="h-3.5 w-3.5" />
              {{ app.installed ? '已安装' : '未检测到' }}
            </span>
          </div>

          <h2 class="mt-3 text-base font-bold">{{ app.displayName }}</h2>
          <p class="mt-1 break-all font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
            {{ app.executableHint || '未在默认安装目录或注册表路径中找到可执行文件' }}
          </p>
        </div>

        <div class="mt-4 pt-3 border-t border-[var(--home-border)]">
          <button
            type="button"
            class="steward-btn w-full"
            :class="{ 'steward-btn-primary': app.installed }"
            :disabled="!app.installed || busyTarget === app.target"
            @click="handleLaunch(app.target)"
          >
            <Play class="h-3.5 w-3.5" />
            {{ busyTarget === app.target ? '正在拉起…' : '立即拉起' }}
          </button>
        </div>
      </div>
    </div>

    <div class="steward-card space-y-3 p-5">
      <div class="flex items-center gap-2 text-sm font-semibold">
        <Terminal class="h-4 w-4 text-[var(--home-primary)]" />
        Mode A 本地协作命名管道契约
      </div>
      <p class="text-xs text-[hsl(var(--muted-foreground))]">
        知微 TeachCraft、SecRandom 与 Corkboard 各自保持独立集控凭证与进程边界，同时通过重叠异步 I/O 命名管道与 Steward 交换班级切换事件与本地状态摘要。
      </p>
      <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div class="rounded-lg border border-[var(--home-border)] bg-[hsl(var(--background))] p-3">
          <div class="text-[11px] text-[hsl(var(--muted-foreground))]">NamedPipe 端点地址</div>
          <div class="mt-1 font-mono text-xs font-semibold">{{ snapshot.pipeName }}</div>
        </div>
        <div class="rounded-lg border border-[var(--home-border)] bg-[hsl(var(--background))] p-3">
          <div class="text-[11px] text-[hsl(var(--muted-foreground))]">安全白名单策略</div>
          <div class="mt-1 flex items-center gap-1.5 text-xs font-medium">
            <Layers class="h-3.5 w-3.5 text-[var(--home-primary)]" />
            <span>仅枚举 3 个官方应用 · 拒绝任意路径或命令行注入</span>
            <ExternalLink class="h-3 w-3 opacity-60" />
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
