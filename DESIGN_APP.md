# Mobile Design System: Dodo Plus App (Tactile Mobile Utility)

> [!IMPORTANT]
> **Platform Scope (Mobile Apps Only):** This specification (`DESIGN_APP.md`) governs **all mobile clients** — **Android** (`android/`, Jetpack Compose, API 36+ & HarmonyOS 7.0+ via DroiTong), **iOS / iPadOS** (future SwiftUI + `NEPacketTunnelProvider`), and future native mobile shells.
> For the **Desktop** client (`crates/dodo-ui`, `oxiview` macOS / Windows / Linux workstation), use [`DESIGN.md`](DESIGN.md) instead.

**Design Benchmark:** **OpenVPN Connect (Android / iOS)** — Multi-Profile toggle cards, inline expandable live session telemetry, single-file `.dodo.yaml` import & hardware vault sheet, single-column mobile diagnostics & grouped settings  
**Stitch Canonical Source:** Project `projects/13699528872484726557` (`Dodo Plus Mobile (Android)`), Design System `assets/9ce5e46ef61d4d38b0c796cfec3897ae` (`Dodo Plus`)

---

## 1. Visual Theme, Philosophy & Mobile Ergonomics

Dodo Plus Mobile translates the full Rust tunnel and split-routing core (`dodo-core` + `dodo-transport` + `dodo-client` + in-TUN `dodo-dns-stub`) into a calm, tactile, one-handed mobile utility app modeled after **OpenVPN Connect**:

- **Tactile Utility over Consumer Gimmicks:** Crisp `#FFFFFF` cards sit cleanly over a cool, airy `#F6F7FB` canvas framed by `1px` `#E2E5EE` hairline borders. No oversized glowing power dials, no world-map backdrops, no glassmorphism, and no fake commercial server/subscription stores.
- **One-Handed Single-Column Flow:** Compact mobile viewports (`< 600dp` / `< 600pt`) use a strict single-column vertical card rhythm with `16dp/pt` outer margins, a pinned 4-destination Bottom Navigation Bar (`连接` / `分流` / `诊断` / `设置`), and modal Bottom Sheets for contextual credential entry and rule creation.
- **Touch-First Comfort:** Every interactive row, switch, chip action, segmented option, and icon button maintains a minimum **`48dp` (Android / HarmonyOS) / `44pt` (iOS)** touch target with clear pressed/ripple/highlight feedback.
- **Dual-Channel Status Encoding:** Tunnel state (`Connected`, `Holding`, `Connecting`, `Disconnected`, `Error`), routing verdicts (`TUNNEL`, `DIRECT`, `REJECT`), and system advisories always pair semantic color tokens with explicit text labels and geometric status indicators—never color alone.
- **100% Real Engine Discipline:** Every screen and control maps 1:1 to the headless mobile domain contract (`DodoVpnRepository` / `crates/dodo-mobile` UniFFI). Features pruned or unsupported on non-root mobile sandboxes—such as QR code profile scanning, remote subscription URLs, or desktop `flush_dns_on_start` (`启动时清理系统 DNS 缓存`)—are strictly excluded from all mobile UIs.

---

## 2. Color Palette & Stitch Semantic Tokens

Anchored in Stitch Design System `assets/9ce5e46ef61d4d38b0c796cfec3897ae` (`colorMode: LIGHT`, `colorVariant: FIDELITY`, `overridePrimaryColor: #5E6AD2`, `overrideSecondaryColor: #16A34A`, `overrideNeutralColor: #0F172A`), with full Material 3 / SwiftUI semantic token mapping and Dark Mode counterparts.

### 2.1 Surface & Border Hierarchy

| Token Role | Stitch / M3 Token | Light Value | Dark Value (System Adaptive) | Functional Use |
| --- | --- | --- | --- | --- |
| **App Canvas** | `canvas` / `background` | `#F6F7FB` (M3 `#FAF8FF`) | `#0B0D13` | Root scrollable screen backdrop, top bar & bottom bar base |
| **Card Surface** | `surface_container_lowest` | `#FFFFFF` | `#131722` | Profile cards, telemetry card, rule cards, grouped settings sections, bottom sheets |
| **Inset Subtle Surface** | `surface_container_low` | `#F2F3FF` | `#191E2B` | Metric sub-tiles (Download/Upload blocks), segmented control recessed track, read-only fields |
| **Container Fill** | `surface_container` | `#EAEDFF` | `#202637` | Inactive chip backgrounds, subtle icon wells, active nav pill indicator wash |
| **Container High** | `surface_container_high` | `#E2E7FF` | `#283044` | Pressed card/row highlight, switch off-track |
| **Card Hairline Border** | `card_border` / `outline_variant` | `#E2E5EE` (M3 `#C6C5D5`) | `#262C3D` | `1px` (`1dp` / `1pt` hairline) card borders, list dividers, default input strokes |
| **Outline Strong** | `outline` | `#767684` | `#646D82` | Unchecked radio/checkbox strokes, subtle secondary control borders |

### 2.2 Text Hierarchy

| Token Role | Stitch / M3 Token | Light Value | Dark Value | Functional Use |
| --- | --- | --- | --- | --- |
| **Text Primary** | `neutral` / `on_surface` | `#0F172A` (M3 `#131B2E`) | `#F1F5F9` | App titles, profile names, primary metrics, setting titles (`≥ 12:1` contrast) |
| **Text Secondary** | `text_secondary` / `on_surface_variant` | `#64748B` (M3 `#454652`) | `#94A3B8` | Subtitles, `host:port · user` metadata, section headers, helper descriptions |
| **Text Muted** | `text_muted` | `#94A3B8` | `#64748B` | Input placeholders, disabled action labels (`-- ms`), chart axis labels (`-30s`) |

### 2.3 Brand & VPN Domain State Semantics

| Domain Role | Stitch / Semantic Token | Light Fill / Surface | Light Fore / Border | Dark Fore / Surface | Functional Use |
| --- | --- | --- | --- | --- | --- |
| **Brand Primary** | `primary_container` / `primary` | `#5E6AD2` (M3 `#4450B7`) | `#FFFFFF` text | `#6E7AE6` / `#FFFFFF` | Primary CTA buttons (`保存并连接`, `探测`, `导出脱敏诊断包`), active nav tab, selected rules/presets, upload sparkline, `隧道 TUNNEL` policy badge (`#EAEDFF` wash + `#4450B7` text) |
| **Connected / Healthy** | `overrideSecondaryColor` / `secondary` | `#ECFDF3` (`rgba(22,163,74,0.10)`) | `#16A34A` (M3 `#006E2D`) | `#22C55E` on `#0D2618` | Active profile `ON` toggle switch, `已连接` status pill, download sparkline & live speed, healthy latency (`28 ms`), `tls.mode: inline · CA 已校验`, `直连 DIRECT` / `已就绪` / `已启用` badges |
| **Holding Kill-Switch** | `holding_warning` / `tertiary` | `#FFFBEB` (M3 `#FFDDBB`) | `#D97706` text / `#F59E0B` border | `#FBBF24` on `#271B09` | `Holding` reconnecting fail-closed banner, active profile Holding switch & `Holding 保护中` pulsing badge, `代理 TCP RST / DNS SERVFAIL 保护生效` indicator, Private DNS conflict advisory |
| **Destructive / Error** | `destructive` / `error` | `#FEF2F2` (M3 `#FFDAD6`) | `#DC2626` (M3 `#BA1A1A`) | `#F87171` on `#311216` | `断开并恢复直连` high-contrast outline CTA inside Holding banner, `重置全部节点与凭据数据`, `REJECT` rule badge, TLS/auth error alerts |

---

## 3. Typography & Tabular Telemetry Rules

Extracted directly from Stitch Design System `assets/9ce5e46ef61d4d38b0c796cfec3897ae`:

- **Bilingual UI Sans Stack:**
  - Android / HarmonyOS: `Inter`, `Noto Sans SC`, `Roboto`, `sans-serif`
  - iOS / iPadOS: `SF Pro` (`-apple-system`), `PingFang SC`, `Inter`, `sans-serif`
- **Technical Monospace Stack:**
  - All Mobile Platforms: `JetBrains Mono` (bundled variable/static font in app assets; fallback `SF Mono` on iOS / `Roboto Mono` on Android)
- **Mandatory Tabular Numerals (`tnum` / `fontFeatureSettings = "tnum"` / `.monospacedDigit()`):**
  - Strictly required for all `IP:port` endpoints (`203.0.113.10:443`), session durations (`02:14:38`), live speeds (`4.8 MB/s`, `620 KB/s`), cumulative byte totals (`1.42 GB`), latencies (`28 ms`), retry counters, `FD` & stream slot gauges (`42/32768`, `18/1008`), DNS hit counts (`48/100`), package bundle IDs, `.dodo.yaml` filenames, and core log lines. Live 1 Hz telemetry updates must never cause horizontal layout jitter.

| Stitch Type Token | Size / Line Height | Weight | Tracking | Mobile Component Application |
| --- | --- | --- | --- | --- |
| `headline-lg` | `28sp/pt` / `36` | `700` | `-0.02em` | Optional large onboarding / hero metric |
| `headline-md` | `22sp/pt` / `28` | `600` | `-0.015em` | Top App Bar primary screen titles (`Dodo Plus`, `分流策略`, `诊断与工具箱`, `设置`) |
| `headline-sm` | `18sp/pt` / `24` | `600` | `-0.01em` | Active Profile name (`Tokyo-Edge-01`), Bottom Sheet modal titles (`输入认证凭据`) |
| `body-lg` | `16sp/pt` / `24` | `400`–`500` | `0` | Saved profile titles, grouped settings row primary titles, input text |
| `body-md` | `14sp/pt` / `20` | `400` | `0` | Banner body copy, settings row descriptions, rule metadata |
| `body-sm` | `12sp/pt` / `16` | `400` | `0` | Footer captions, security vault hints, diagnostic sanitization notes |
| `label-lg` | `14sp/pt` / `20` | `600` | `0` | Primary & outline button labels, active segmented control pills, card headers |
| `label-md` | `12sp/pt` / `16` | `500` | `+0.01em` | Section headers (`已保存配置`, `传输协议`), status badges (`已连接`, `Holding 保护中`), bottom nav labels |
| `label-sm` | `11sp/pt` / `14` | `500` | `+0.02em` | Rule type chips (`DOMAIN-SUFFIX`, `GEOIP`, `IP-CIDR`), chart axis markers |
| `mono-lg` | `20sp/pt` / `28` | `600` | `0` (`tnum`) | Live Download / Upload throughput readouts (`4.8 MB/s`, `620 KB/s`, `0 B/s`) |
| `mono-md` | `14sp/pt` / `20` | `500` | `0` (`tnum`) | Session timer (`02:14:38`), `host:port · user`, PathTrace target & IP, rule payloads (`google.com`, `192.168.0.0/16`) |
| `mono-sm` | `12sp/pt` / `16` | `500` | `0` (`tnum`) | Protocol tags (`HTTP/3 · QUIC`, `HTTP/2 · 4 通道`), latency (`28 ms`), `DatapathHealth` (`FD 42/32768 · 流槽 18/1008`), ABI info, core logs |

---

## 4. Layout Grid, Shape Scale, Elevation & Motion

### 4.1 Spatial Grid & Safe Insets
- **Edge-to-Edge Viewport:** Always draw behind system status bars and bottom gesture navigation bars (`enableEdgeToEdge()` on Android 16; full-bleed `SafeArea` inset handling on iOS; `expandSafeArea` on HarmonyOS), applying proper top status bar padding and bottom navigation + gesture bar inset padding.
- **Compact Phone (`< 600dp` / `< 600pt`):** 4-column fluid grid, `16dp/pt` (`1rem`) outer horizontal margin, `12–16dp/pt` vertical card spacing, `16dp/pt` internal card padding (`space-md`), `8dp/pt` (`space-sm`) tight element gap. Only paired compact widgets (2-up Download/Upload tiles, 2-up Quick Rule Preset cards, 2-up `固定直连`/`固定隧道` buttons) sit side-by-side.
- **Foldables & Tablets (`≥ 600dp` / iPad Medium-Expanded):** May expand outer margins to `24dp/pt` (`1.5rem`) and place Active Profile + Session Telemetry alongside Saved Profiles on an 8/12-column adaptive grid while preserving mobile touch targets (`48dp`/`44pt`) and bottom/rail navigation.

### 4.2 Shape Scale (Stitch `ROUND_EIGHT` / `rounded` tokens)
- `rounded-sm` (`4dp/pt`): Inline code tags, mini rule-type badges (`DOMAIN-SUFFIX`).
- `rounded-DEFAULT` (`8dp/pt`): Primary/secondary buttons (`48dp` height), text inputs, inner metric sub-cards.
- `rounded-md` (`12dp/pt`): Nested PathTrace result card, compact advisory banners, FAB (`12–9999px` pill).
- `rounded-lg` (`16dp/pt`): **Standard primary cards** (Active Profile card, Session Stats card, Saved Profile cards, Rule cards, Grouped Settings containers).
- `rounded-xl` (`24dp/pt`): **Modal Bottom Sheets** top-left & top-right corners (`输入认证凭据`, `+ 新增规则`).
- `rounded-full` (`9999px`): Segmented routing mode pills, status chips (`已连接`, `28 ms`, `测速`), protocol badges, toggle switches, active bottom-nav icon pill.

### 4.3 Elevation & Motion
- **Hairline-First Depth:** Resting cards use `0dp` shadow and rely strictly on `#FFFFFF` over `#F6F7FB` contrast plus `1px #E2E5EE` borders.
- **Floating Surfaces Only:** Floating Action Buttons (`+ 新增规则`), sticky bottom export bars, and modal Bottom Sheets use a soft, extra-diffused ambient shadow (`0 4px 12px rgba(15, 23, 42, 0.06)` for FABs; `0 -8px 28px rgba(15, 23, 42, 0.12)` + `32%` dimmed scrim for Bottom Sheets).
- **Motion Discipline:** `180ms ease-out` segmented pill & toggle switch thumb transitions; `220ms cubic-bezier(0.2, 0, 0, 1)` accordion height expansion (`会话流量统计` / `数据面健康度` / `高级容量手动覆盖`) and Bottom Sheet slide-up. Respect system `Reduce Motion` / `ANIMATOR_DURATION_SCALE` by collapsing spatial motion to instant opacity crossfades.

---

## 5. Core Mobile Component Specifications

1. **Top App Bar (`56–64dp/pt`):**
   - Transparent / `#F6F7FB` canvas-blended bar (gains `1px #E2E5EE` bottom divider on scroll).
   - Home screen left: `32dp` rounded-square Indigo shield mark + `Dodo Plus` (`headline-md`); right: `48dp` touch-target icon buttons for **Live Log Drawer (`>_`)** and **Import Profile (`+`)**.
   - Secondary tabs left: Screen title (`分流策略`, `诊断与工具箱`, `设置`); right: single high-value contextual pill (`</> YAML 源码编辑` or `自动脱敏已启用`).
2. **Segmented Pill Switchers (`44–48dp/pt` container):**
   - Recessed `#EAEDFF` / `#F2F3FF` pill or rounded track (`1px #E2E5EE` border, `4dp` inner padding) with floating `#FFFFFF` (or `#5E6AD2` primary filled for sub-tabs) active thumb.
   - Used for Home Routing Mode (`规则（智能分流）` | `全局` | `直连`), Rules Sub-View (`分流规则` | `分应用代理 (Per-App)`), and Diagnostics Sub-View (`核心日志` | `网络工具箱` | `DNS 命中 (N/100)`).
3. **OpenVPN-Style Profile Card:**
   - `#FFFFFF` card (`16dp` radius, `1px #E2E5EE` border; when `Connected`, subtle `#16A34A` tint accent; when `Holding`, `1px #F59E0B` amber border).
   - Top metadata row: Status pill (`● 已连接` Emerald or `● Holding 保护中` Amber) + Protocol pill (`HTTP/3 · QUIC` or `HTTP/2 · 4 通道`).
   - Main row: Profile display name (`headline-sm`), monospace subtitle (`203.0.113.10:443 · alice`), and a large right-aligned **Connection Toggle Switch** (`52×32dp`, Emerald `#16A34A` when Connected, Amber `#D97706` when Holding, Cool Gray when Disconnected).
   - Active profile footer row (`1px` top hairline divider): Monospace tunnel latency chip (`● 28 ms` or `隧道探活等待中 · -- ms`) on left + tappable outline pill button (`测速`) on right.
4. **Expandable Session Traffic & Datapath Health Card:**
   - Sits directly beneath the active profile card when `Connected` or `Holding`.
   - Header: `会话流量统计` (`label-lg`) + live monospace session timer `02:14:38` (`mono-md`).
   - 2-column metric tiles (`#F2F3FF` / `#F6F7FB` inset surface, `12dp` radius):
     - **下行 Download**: `4.8 MB/s` (`mono-lg`, Emerald `#16A34A`) + `累计 1.42 GB` (`mono-sm`).
     - **上行 Upload**: `620 KB/s` (`mono-lg`, Indigo `#5E6AD2`) + `累计 186 MB` (`mono-sm`).
   - **30-Second Dual-Line Sparkline Chart**: Clean smooth SVG/Canvas path over 3 subtle dashed horizontal gridlines (`-30s` to `现在`), Emerald area/stroke for Download, Indigo stroke for Upload (hidden or replaced by `代理 TCP RST / DNS SERVFAIL 保护生效` badge during `Holding`).
   - **Collapsed DatapathHealth Accordion Footer**: Single compact row `● 数据面健康度 · 正常 (FD 42/32768 · 流槽 18/1008)` with chevron `⌄`; tapping expands `PROXY 字节预算`, `主泵积压`, and drop counters without cluttering everyday use.
5. **Holding Kill-Switch Banner & Non-Blocking System Advisory Strip:**
   - **Holding Banner**: High-visibility `#FFFBEB` card with `1px #F59E0B` border at top of Home screen during unexpected network handover/loss: shield-alert icon, bold explanation (`重连保护中（Holding）— 已阻断代理流量与 DNS 防泄漏，正在重连...`), monospace handover context (`网络切换 Wi-Fi → 5G · 第 2 次快速重连 · TUN 防泄漏存活`), and a full-width `48dp` white button with `#DC2626` destructive border & label **`断开并恢复直连`**.
   - **System Advisory Strip**: Compact single-row `#FFFFFF` card (`1px #E2E5EE` border) beneath Holding banner (or top of Home when connected) for non-blocking OS warnings such as `检测到系统开启严格加密 DNS，建议改为自动` with `查看说明 >`.
6. **Modal Bottom Sheet (`24dp/pt` top radius):**
   - Top centered `36×4dp` drag handle (`#CBD5E1`), `20dp` horizontal padding, keyboard-avoidant (`imePadding()`).
   - Houses credential unlock/save flows and rule creation forms without pushing full-screen navigation stacks.
7. **4-Destination Bottom Navigation Bar (`64–80dp/pt` incl. inset):**
   - Fixed 4 destinations across all mobile platforms:
     1. **`连接`** (Home / Profiles & Live Telemetry)
     2. **`分流`** (Split-Routing Rules & Per-App Proxy)
     3. **`诊断`** (Core Logs, Network Toolbox & DNS Hits + Sanitized `.md` Export)
     4. **`设置`** (Grouped Mobile Settings)

---

## 6. Eight Canonical Mobile Screens & Stitch Reference Index

All 8 canonical screens are hosted in Stitch project **`projects/13699528872484726557`** sharing Design System **`assets/9ce5e46ef61d4d38b0c796cfec3897ae`**:

| # | Screen Name | Stitch `screenId` | `DodoVpnRepository` State & Action Bindings | Key UI Anatomy & Real-Feature Rules |
| --- | --- | --- | --- | --- |
| **M1** | **连接首页 · 多 Profile 与实时统计** (`Dodo Plus — VPN Home`) | `a6cde54d1a174fcc851725172028ee2a` | `profiles`, `connectionState=Connected`, `routingMode`, `liveStats`, `toggleProfileConnection`, `setRoutingMode`, `probeTunnelLatency` | Top bar (`>_`, `+`); 3-way routing pill (`规则（智能分流）`/`全局`/`直连`, where `直连` releases mobile TUN fd for zero battery drain); Active Profile card (`Tokyo-Edge-01`, `HTTP/3 · QUIC`, Emerald ON switch, `28 ms` + `测速`); Session Stats card (timer, DL/UL tiles, 30s sparkline, collapsed `DatapathHealth`); Saved Profiles (`HK-Backup-H2`, `SG-Dev`). |
| **M2** | **断线防泄漏保护态与系统冲突横幅** (`Holding Kill-Switch Home`) | `5aa1870cc47648aba7c53a3c5461759a` | `connectionState=Holding`, `networkBanner`, `disconnect()` | Amber Holding banner (`已阻断代理流量与 DNS 防泄漏，正在重连...`) + `断开并恢复直连` button; non-blocking Private DNS conflict advisory strip; Active Profile in `Holding 保护中` state (`-- ms`, disabled `测速`); zeroed `0 B/s` stats with `代理 TCP RST / DNS SERVFAIL 保护生效` badge. |
| **M3** | **导入 `.dodo.yaml` 与安全密钥库凭据弹窗** (`Import & Credential Sheet`) | `c6298e8832e14256b2fcb8a95817e806` | `importProfileFromUri`, `importProfileFromText`, `saveCredentials`, `toggleProfileConnection` | 3 import tiles ONLY: `选择 .dodo.yaml 文件`, `从剪贴板粘贴 YAML`, `手动编辑文本` (**NO QR scanner, NO subscription URL**); parsed inline CA preview card (`alice.dodo.yaml`, `tls.mode: inline · CA 已校验`, `端点`, `SNI`); foreground Credential Bottom Sheet (`账号`, `密码`, `使用系统安全密钥库硬件加密保存密码` switch, `保存并连接` CTA). |
| **M4** | **分流规则与分应用代理** (`Split-Routing Rules & Per-App Proxy`) | `67c7528e695445758b237d95e3a56213` | `rulesState`, `perAppPolicy`, `applyPreset`, `addRule`, `deleteRule`, `applyRulesYaml`, `updatePerAppPolicy` | Top `</> YAML 源码编辑` chip; `分流规则` \| `分应用代理 (Per-App)` switcher; 2 preset cards (`绕过国内 · CN/局域网直连`, `全局隧道`); search bar; single-column rule cards (`DOMAIN-SUFFIX`, `GEOIP`, `IP-CIDR`) with swipe/tap delete; Per-App policy (`全部应用`/`绕过选中应用`/`仅代理选中应用`) + app checklist; `+ 新增规则` FAB. |
| **M5** | **诊断、网络工具箱与脱敏导出** (`Diagnostics & Network Toolbox`) | `6596d9f29cb740d4b4e95a17703f5d57` | `logs`, `dnsHits`, `runPathTrace`, `runTunnelPing`, `runDnsLookup`, `pinDomain`, `clearDnsHits`, `exportDiagnosticBundle` | `核心日志` \| `网络工具箱` \| `DNS 命中 (48/100)` tabs; Network Toolbox (`PathTrace 路由追踪`/`隧道 Ping`/`DNS 解析` + target input + structured result card with verdict/protocol/RTT/IP/GeoIP/matched rule); single-column DNS hit cards with 1-tap `固定直连`/`固定隧道`; live log preview; sticky bottom `导出 / 分享脱敏诊断包 (.md)` button invoking OS Share Sheet / File Saver. |
| **M6** | **移动端分组设置页** (`Grouped Mobile Settings`) | `7c4fbbb9b3c24daf9ca712d40cace0e1` | `updateTransportPrefs`, `updateCapacityPrefs`, `importGeoIpDatabase`, `resetAllData` | Single-column grouped cards (**NO `启动时清理系统 DNS 缓存` toggle**): 1) **传输协议** (`QUIC (HTTP/3 默认)` vs `TCP 兼容 (HTTP/2 多通道, 当前 4 通道)`), 2) **安全与常驻** (`Holding 断线防泄漏开关`, `系统「始终开启的 VPN」设置引导`, `下拉快捷磁贴 / 控制中心开关`), 3) **高级容量与缓冲** (collapsed `自动协商 · 1 GiB 移动包络上限 · 1008 流槽`, expandable manual overrides), 4) **分流数据库** (`内置 GeoLite2-Country.mmdb 已就绪` + `导入更新 .mmdb`), 5) **通用与危险区** (`界面语言`, `版本与构建架构`, red `重置全部节点与凭据数据`). |
| **M7** | **分流规则 · 继承云端配置** (Sync cloud rules) | `95b8781699b8473ca7f910d2d6a75e8d` | `rulesState`, `setSyncCloud`, `applyRulesYaml`, `applyPreset`, `addRule`, `deleteRule` | Extends M4. Cloud panel above presets, search and source pills, ordered local and locked shared rule cards, priority caption. |
| **M8** | **DNS 命中 · 出站筛选与规则溯源** (DNS hits and rule sources) | `1d3680b2ce4d42769b560753e2079938` | `dnsHits`, `clearDnsHits`, `pinDomain`, `runPathTrace` | Extends M5. Three outbound segments below search and clear, source and policy badges, matching expression and local override hint. |

### 6.1 M7 · 继承云端配置

- Use the cloud icon in a `surfaceContainer` well and a 48dp switch. Pair `已关闭`, `待认证拉取` or emerald `● 已认证同步` with the current endpoint, rule count and `rev #N` in a monospaced 8dp inset. Show the selected profile endpoint and `待连接` offline. Refresh the authenticated snapshot during the session.
- The switch and YAML editor share the top-level boolean `sync-cloud: true|false`. Omission enables sync. Reject invalid values before applying. Preserve the setting through presets, local edits and profile reload. Shared rules stay out of editable YAML.
- Below search, provide 48dp source pills `全部生效 (N)`, `自定义 (N)` and `☁ 云端下发 (N · 只读)`. Count matching enabled rows. Show local domain/IP-CIDR rules first, enabled shared domains next, then local GEOIP / MATCH fallbacks. Repeat this priority beneath the list. Only local rows expose delete, using their original local index. Shared rows pair an indigo cloud badge with a muted lock and `只读`.

### 6.2 M8 · DNS 命中

- Filter by domain or IP before counting `全部 (N)`, `仅隧道 (T)` and `仅直连 (D)`. Include TUNNEL and PROXY in the tunnel segment, DIRECT in direct and every outbound in all.
- Pair the domain with a source badge (`☁ 云端`, `自定义` or `默认`) and policy badge. A local pin takes precedence. Show the matched expression when supplied and place `本地固定将覆盖云端共享规则` below pin actions on cloud hits. Use the same source badge before the matched rule in PathTrace.

---

## 7. Cross-Mobile Platform Adaptation Matrix (Android / iOS / HarmonyOS)

While all mobile clients share the exact visual hierarchy, color tokens, typography, and 8-screen reference set above, platform-specific OS capabilities adapt cleanly at well-defined seams:

| Capability Seam | Android 16+ (Jetpack Compose) | HarmonyOS 7.0+ (DroiTong Container) | iOS / iPadOS (SwiftUI + NetworkExtension) |
| --- | --- | --- | --- |
| **Credential Hardware Vault** | Android Keystore `AES/GCM/NoPadding` (TEE hardware-backed) | Android Keystore automatic fallback to software-backed keystore (never force `StrongBox`) | iOS Keychain Services (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` in App Group) |
| **`.dodo.yaml` Open-With & Share** | Intent filter (`ACTION_VIEW` / `ACTION_SEND`) + SAF `OpenDocument` | Android SAF / Share inside DroiTong container + clipboard paste | `UTType` `.dodo.yaml` Document Types + `UIDocumentPicker` / Share Sheet + clipboard paste |
| **Per-App Proxy (`分应用代理`)** | Full support (`addDisallowedApplication` / `addAllowedApplication`; never exclude `app.dodoplus` itself) | Full support for Android apps installed inside DroiTong container (with scope note banner) | Hidden on consumer iOS builds (unless MDM Per-App VPN profile is active); `分流` tab shows full `分流规则` view directly |
| **Quick Toggle & Always-On** | `DodoTileService` Quick Settings Tile + System Always-On VPN settings deep-link | Silent graceful degradation when host QS Tile is absent | iOS Control Center VPN toggle / Shortcuts intent + On-Demand VPN rules |
| **Build & Binary Metadata Row** | `vX.Y.Z · 16 KB Page-Aligned · arm64-v8a` | `vX.Y.Z · 16 KB Page-Aligned · arm64-v8a (DroiTong)` | `vX.Y.Z · arm64 · NEPacketTunnel (15 MB MemCap)` |
