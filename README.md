# SECTL 集控管家（SECTL Steward）

面向校园教室 Windows 终端的轻量化本地守护与远程集控终端应用，配套 [SECTL-One-Stop](https://sectl.cn) 集控中心 v4 协议运行，并与知微（TeachCraft）、SecRandom、Corkboard 通过本地异步命名管道协同。

## 技术架构

- **核心层 `crates/steward-core`**：SECTL Hub v4 WebSocket 状态机（`platform: "steward"`）、512 条 LRU 防重放与指令短过期保护、`Revoked` 终态锁定、Overlapped Windows 命名管道 `\\.\pipe\sectl-steward`、PBKDF2-SHA256 本地应急管理员 PIN、SECTL OAuth 2.0 + PKCE（S256）及回环回调服务、磁盘持久化探针。
- **Windows 原生层 `crates/steward-win`**：DPAPI 凭据加密（`CryptProtectData` / `CryptUnprotectData`）、`sysinfo` 无 PII 硬件状态摘要、官方应用白名单安全启动、异步熄屏与可随时本地取消的 `>= 10s` 电源倒计时协调器、`HKCU\...\Run` 自启开关与单实例互斥锁。
- **桌面壳与界面 `crates/steward-app` + `src/`**：Rust + Tauri v2 + Vue 3 + Vite + Tailwind v4。支持 `--background` 无窗口托盘常驻、关窗销毁 WebView 释放内存、置顶通知条 / 应急锁屏幕布 / 电源倒计时取消浮层，以及基于当前应用主题（浅色 / 深色 / 跟随系统）渲染的 OAuth 授权结果页。

## 本地开发与构建

前置环境：Rust toolchain、Node.js（含 Edge WebView2 运行时）。

```powershell
# 安装前端依赖与运行前端单元测试
npm install
npm run test

# 构建前端静态资源（Tauri custom-protocol 模式会内嵌 dist/）
npm run build

# 运行 Rust 工作区全部单元测试
cargo test --workspace

# 编译独立桌面端 Release 可执行文件
cargo build --release -p steward-app

# 如需连接 Vite 热更新开发调试
npm run tauri:dev
```
