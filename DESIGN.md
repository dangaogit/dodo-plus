# Design System: Dodo Plus Desktop (Linear Precision)

> [!IMPORTANT]
> **Platform Scope (Desktop Only):** This specification (`DESIGN.md`) governs the **Desktop** client (`crates/dodo-ui`, native `oxiview` window on macOS / Windows / Linux).
> For **Mobile Apps** (**Android**, **iOS**, HarmonyOS, or other mobile shells), follow [`DESIGN_APP.md`](DESIGN_APP.md) instead.

**Design Paradigm:** `oxiview` **Linear Precision** (100% native `LinearPalette` with Linear Indigo `#5E6AD2` primary accent)  
**Platform:** Desktop native client (macOS / Windows / Linux), default window `1120×720` (minimum `840×540`), Light and Dark dual appearance following system settings.

---

## 1. Visual Theme & Atmosphere

Dodo Plus is a precision engineering VPN and split-routing desktop client built on a Rust core (HTTP/3 over QUIC + TLS 1.3 / HTTP/2 TCP fallback, utun Capture + userspace Delivery). Its visual language adopts `oxiview` **Linear Precision**:

- **Aesthetic Philosophy:** Calm, high-density, utilitarian desktop craft. Quiet neutral surfaces step cleanly by tone and 1-point hairline borders—never glassmorphism, blurred purple backdrops, neon glows, or oversized decorative power dials.
- **Tonal Separation:** Workspace depth is communicated through surface step-ups (`canvas` → `base` → `elevated` → `container`), crisp 1-point borders, and disciplined whitespace on a 4-point grid.
- **Legibility First:** Primary reading text maintains at least `12:1` contrast; secondary metadata and primary button labels maintain at least `4.5:1` contrast in both Light and Dark appearances.
- **Dual-Channel Status Encoding:** Never rely on color alone for VPN tunnel state, routing policy, or datapath pressure. Always pair semantic hues with explicit text labels and geometric status dots or outline icons.
- **Real-Feature Discipline:** Every screen and control represents live `dodo-client` control-socket functionality (`dodo_bridge::control`). Static mock clusters, fake subscription importers, unimplemented tray popovers, and placeholder checkboxes are strictly excluded.

---

## 2. Color Palette & Roles

All 27 semantic roles map 1:1 to `oxiview`'s contrast-audited `LinearPalette` (`oxiview-style/src/linear.rs`).

### Surface & Border Ladder

| Semantic Role | Light Value | Dark Value | Functional Role |
| --- | --- | --- | --- |
| **Canvas** (`canvas`) | Cool Mist Gray (`#F1F2F6`) | Deep Obsidian (`#08090B`) | Window shell background and left navigation sidebar |
| **Base** (`base`) | Soft Alabaster (`#F7F8FA`) | Charcoal Slate (`#0B0C0E`) | Top header bar, sticky table headers, inset chart/log wells, settings sub-nav |
| **Elevated** (`elevated`) | Pure White (`#FFFFFF`) | Graphite Panel (`#101114`) | Primary content cards, table containers, text inputs, and modal dialogs |
| **Container** (`container`) | Pale Slate (`#E8EAF0`) | Muted Slate (`#191C22`) | Neutral hover fills, segmented control recessed tracks, keycaps, compact chips |
| **Container High** (`container_high`) | Cool Silver (`#DFE1E8`) | Elevated Slate (`#22252E`) | Pressed neutral controls, switch off-track, Dark floating segmented thumb |
| **Control Thumb** (`@control_thumb`) | Pure White (`#FFFFFF`) | Elevated Slate (`#22252E`) | Active floating thumb inside horizontal Segmented controls |
| **Border Subtle** (`border_subtle`) | Hairline Mist (`#D9DCE5`) | Deep Hairline (`#272A34`) | 1-point card frames, table gridlines, header dividers, and default input strokes |
| **Border Strong** (`border_strong`) | Cool Slate (`#8B90A0`) | Steel Gray (`#5F6575`) | Hover borders, unchecked checkboxes, and emphasized separators |

### Text Hierarchy

| Semantic Role | Light Value | Dark Value | Functional Role |
| --- | --- | --- | --- |
| **Text Primary** (`text_primary`) | Near Black (`#121316`) | Crisp Off-White (`#F2F3F5`) | Page headings, section titles, primary body text, KPI numbers |
| **Text Secondary** (`text_secondary`) | Slate Ink (`#575B69`) | Cool Gray (`#9BA1AE`) | Form labels, table headers, secondary descriptions, metadata |
| **Text Muted** (`text_muted`) | Muted Slate (`#8B90A0`) | Dim Steel (`#5F6575`) | Input placeholders, line numbers, supplementary hints, inactive icons |

### Brand Accent & VPN Domain Semantics

| Semantic Role | Light Value | Dark Value | Functional Role |
| --- | --- | --- | --- |
| **Primary Accent** (`accent`) | Linear Indigo (`#5E6AD2`) | Linear Indigo (`#5E6AD2`) | Primary CTA buttons, active focus rings, download curve, `TUNNEL` / `Proxy` policy accent |
| **Accent Hover** (`accent_hover`) | Deep Indigo (`#4B56C0`) | Bright Indigo (`#717CE0`) | Primary button hover fill (Light) or hover border emphasis (Dark, keeping `#5E6AD2` fill for 4.70:1 label contrast) |
| **Accent Pressed** (`accent_pressed`) | Pressed Indigo (`#3F49B0`) | Muted Indigo (`#4C57BD`) | Active pressed fill for primary buttons |
| **On Accent** (`on_accent`) | Pure White (`#FFFFFF`) | Pure White (`#FFFFFF`) | High-contrast label text on filled Indigo primary buttons |
| **Accent Container** (`accent_container`) | Pale Indigo Wash (`#E1E5FA`) | Deep Indigo Tint (`#262B47`) | Selected sidebar/list/table rows (paired with a 2-point left `#5E6AD2` bar) and `TUNNEL` / `Proxy` badge surface |
| **Focus Ring** (`focus_ring`) | Linear Indigo (`#5E6AD2`) | Linear Indigo (`#5E6AD2`) | 2-point keyboard focus ring (+2pt offset on standalone controls, −2pt inset on table/list rows) |
| **Healthy / Connected / DIRECT** (`diff_add_*`) | Emerald (`#16A34A`) on Mint Tint (`#ECFDF3`), Deep Forest Text (`#14532D`) | Bright Emerald (`#22C55E`) on Deep Pine (`#0D231A`), Soft Mint Text (`#86EFAC`) | Connected status pill, healthy datapath gauges, upload throughput curve, `DIRECT` policy badge, YAML compile success |
| **Warning / Holding / Connecting** (`warning_*`) | Amber Border (`#D97706`) on Warm Cream (`#FEF7E6`), Deep Ochre Text (`#78350F`) | Vivid Amber (`#F59E0B`) on Deep Umber (`#231B0E`), Warm Sand Text (`#FDE68A`) | `holding` reconnecting-paused banner, FD/flow soft threshold warning, DNS rule budget soft warning (≥80/100) |
| **Error / REJECT / Critical** (`error` / `error_bg`) | Signal Red (`#DC2626`) on Soft Rose (`#FEE2E2`) | Coral Red (`#F87171`) on Deep Crimson (`#3B1519`) | Disconnect/destructive actions, TLS/auth errors, `REJECT` policy badge, FD ≥80% / `EMFILE` critical alerts, YAML syntax errors |

---

## 3. Typography Rules

- **UI Sans Stack:** `Inter`, `-apple-system`, `BlinkMacSystemFont`, `PingFang SC`, `Noto Sans SC`, `Microsoft YaHei`, `sans-serif`.
- **Code & Network Data Stack:** `JetBrains Mono`, `SF Mono`, `Cascadia Code`, `PingFang SC`, `Noto Sans SC`, `monospace`.
- **Tabular Figures (`tnum`):** Mandatory for all live speeds (`KB/s`, `MB/s`), latencies (`ms`), uptimes (`HH:MM:SS`), FD/flow/budget gauges, drop counters, DNS hit counts, ports, timestamps, and YAML line numbers so live 1-second updates never cause horizontal jitter.

| Type Role | Size / Line Height | Weight | Tracking | Functional Use |
| --- | --- | --- | --- | --- |
| `HeadlineLg` | `20px / 28px` | 600 | `-0.3px` | Main view page titles (`状态`, `分流规则引擎`, `系统诊断与开发控制台`, `设置`) |
| `HeadlineMd` | `16px / 24px` | 600 | `-0.2px` | Modal dialog titles (`全方位诊断报告`) and empty-state headings |
| `TitleSm` | `13px / 18px` | 600 | `-0.1px` | Card headers, sidebar app title, pane titles |
| `BodyMd` | `13px / 20px` | 400 | `0` | Form input values, settings explanations, engine advisories |
| `BodySm` | `12px / 18px` | 400 | `0` | Table cells, helper captions, secondary metadata |
| `LabelLg` | `13px / 18px` | 500 | `0` | Button labels, segmented options, sidebar navigation items |
| `LabelSm` | `12px / 16px` | 500 | `+0.1px` | Form field labels, sticky table column headers, status badges |
| `CaptionXs` | `11px / 16px` | 500 | `+0.15px` | Sidebar group labels, editor status bar, compact counter labels |
| `TabularSm` | `12px / 16px` | 500 | `0` | Aligned numeric gauges, latencies, uptime, hit counts (`tnum`) |
| `CodeMd` | `12px / 20px` | 400 | `0` | YAML rule editor, Profile YAML editor, diagnostic report text, log lines |
| `CodeSm` | `12px / 16px` | 500 | `0` | Compact badges (`DOMAIN-SUFFIX`, `utun4`, `HTTP/3`), host:port tags, line numbers |

---

## 4. Component Stylings

- **Buttons:** Comfortable `32px` height (compact toolbar variant `28px`), subtly rounded corners (`6px` radius), `12px` horizontal padding, `LabelLg` centered text.
  - *Primary:* Filled Linear Indigo (`#5E6AD2`) with Pure White (`#FFFFFF`) text; hover `#4B56C0` (Light) / `#5E6AD2` fill with `#717CE0` border (Dark); pressed scales to `0.98` over `80ms`.
  - *Secondary:* `elevated` fill with `1px` `border_subtle` stroke and whisper-soft 1px downward shadow (`5%` ink Light / `35%` black Dark); hover shifts to `container`.
  - *Destructive / Disconnect:* Subtle `error_bg` tint with `1px` `error` border and `error` text.
  - *Loading:* Preserves button width and label with a centered `14px` spinner and `6px` gap.
- **Segmented Controls (Routing Mode, Rule View, Diagnostics Tool, Language):** Recessed `32px` track (`container`, `8px` radius, `1px` `border_subtle`, `2px` padding) containing equal segments and a passive floating `@control_thumb` (`6px` radius, `1px` subtle border, 1px downward shadow) that slides smoothly over `180ms ease-out`. Active label uses `text_primary` weight `600`; inactive uses `text_secondary` weight `500`.
- **Cards & Panels:** Gently rounded corners (`8px` radius), `elevated` surface fill, `1px` `border_subtle` hairline border, `16px` inner padding, zero heavy drop shadows. Nested inset surfaces (chart stage, terminal well, summary strip) use `base` fill with `6px` radius (`max(4, outer - padding)`).
- **Inputs & Selects (`TextField`, `Select`):** Secondary `LabelSm` above a `34–36px` `elevated` shell (`28px` in compact toolbars), `6px` radius, `1px` `border_subtle` stroke, `12px` horizontal padding. Focused state highlights with `2px` `#5E6AD2` focus ring. Validation errors use a `1px` `error` border and weight-500 error text `5px` below.
- **Switches & Checkboxes:** Switch uses `30×18px` pill track (`9px` radius), `container_high` when off, `#5E6AD2` when on, sliding a `12px` white thumb with subtle shadow. Full label row is clickable.
- **Virtual Tables & Lists (Rules, DNS Hit Log, Core Logs):** Compact `30–32px` rows with sticky `LabelSm` headers on `base` surface and `1px` `border_subtle` bottom dividers. Model selection uses `accent_container` + `2px` left Indigo bar; keyboard focus uses a separate `-2px` inset `focus_ring` so both states stay distinguishable.
- **Modal Dialogs (Diagnostic Bundle Export):** `10px` rounded corners, `elevated` surface, `1px` `border_subtle`, dimmed backdrop scrim, and soft modal elevation shadow (`0 16px 40px rgba(0,0,0,0.22)`).
- **Status Pills & Badges:** Compact `4px` radius (or pill for connection state) with explicit status dot or icon + concise text, strictly drawn from the audited semantic pairs above.

---

## 5. Layout Principles, Elevation & Motion

- **4-Point Spatial Grid:** Standard gaps `4px`, `8px`, `12px`, `16px`, `20px`, `24px`. Main workspace uses `20px` outer margin and `16px` card gutters.
- **Persistent Shell Anatomy:**
  - **Left Sidebar (`220px` fixed, `canvas`):** App mark (`logo.png` at `24px`, `6px` radius) + `"Dodo Plus"` + version; 4 navigation items (`状态`, `规则`, `高级`, `设置`); a scrollable `连接配置` list with name, endpoint, active label and `管理` shortcut, compact `"中文" / "EN"` segmented switcher; bottom pinned connection status summary card.
  - **Top Header Bar (`52px` fixed, `base`, `1px` bottom border):** View title + live contextual status badge on left; contextual controls (routing mode segmented bar, rule view switcher, or `"导出诊断包"` button) on right.
  - **Scrollable Workspace (`canvas` backdrop hosting `elevated` cards):** Structured 12-column responsive grid collapsing cleanly down to `840×540`.
- **Elevation Layers:** `Base (0)` tonal + 1px hairline → `Sticky (10)` 1px bottom divider → `Overlay (100)` 1px border + `0 4px 16px rgba(0,0,0,0.08)` → `Modal (200)` scrim + `0 16px 40px rgba(0,0,0,0.22)` → `Toast (300)`.
- **Motion:** `80ms ease-out` hover/press/focus color transitions; `0ms` immediate focus jump on arrow-key navigation; `180ms ease-out` switch/segmented thumb slide; `150ms cubic-bezier(0.2,0,0,1)` overlay entrance (`scale 0.98 → 1`). Under system Reduce Motion, suppress scale/translation and settle immediately.

---

## 6. Implemented Product Scope & Screen Map

Only live `dodo-client` control-socket-backed features are included in design mockups and implementation:

| Screen | Name | Scope (100% Real Runtime Features) |
| --- | --- | --- |
| **S1** | **状态总览 · 已连接** | Active profile name and endpoint (`host:port`), ICMP tunnel latency probe (`测速`), Connect/Disconnect, 3-way routing mode (`规则`/`全局`/`直连`), real protocol (`HTTP/3`/`QUIC`/`TCP / TLS`) & interface (`utun`), 30s live DL/UL throughput chart, Datapath Health (`FD 压力`, `TCP 流槽`, `PROXY 字节预算`, `主泵积压`, 4 drop counters) |
| **S2** | **状态异常与未配置态** | Unconfigured (`尚未配置`) onboarding pointing to Settings; `holding` reconnecting-paused banner with `断开（恢复直连）`; Datapath critical pressure (`FD ≥ 80%` / `EMFILE`) alert list |
| **S3** | **分流规则 · 可视化表（S3+）** | Effective custom/cloud counts, `继承云端配置` switch with authentication, endpoint, revision and live sync state. Combine search with `全部 / 自定义 / ☁ 云端只读`. Virtual table (`序号`, `来源`, `规则类型`, `匹配内容`, `策略`, `操作`) orders local domain/IP rules before authenticated read-only cloud domains and local GEOIP/MATCH fallbacks. Add and delete custom rules only. |
| **S4** | **分流规则 · YAML 编辑器（S4+）** | Line-numbered custom YAML with bidirectional `sync-cloud` (boolean, default `true`), `同步到 YAML`, `解析并应用配置`, UTF-8/line status, validation and compile feedback with merged domain count and revision. Directive reference includes exact `DOMAIN`. Both `绕过国内` and `全局代理` drafts preserve inheritance. |
| **S5** | **高级 · DNS 记录、诊断与日志（S5+）** | DNS hit log with recent/pinned budgets, cloud hit count, `全部 / 仅隧道 / 仅直连` counts intersected with search, clear, nine columns including `来源` after outbound (cloud, custom or default) and one-click `直连`/`隧道` pin. Network Toolbox (`链路`/`Ping`/`DNS`) includes the matched source in `PathTrace`. Live Core Logs support auto-scroll, bundle export, clear and level/module/keyword filters. |
| **S6a** | **设置 · 连接传输与容量** | Settings two-pane sub-nav; `连接传输` (`QUIC` / `TCP（兼容）`, TCP data channel count + server limit + reserved channel note); `连接容量与缓冲` (negotiated summary + 7 numeric fields + save/reset) |
| **S6b** | **设置 · 连接配置、凭据与系统** | Named profiles with a YAML editor, `选择 .yaml`, `加载当前`, `新增配置`, `更新当前` and confirmed `删除当前配置`. Switch while disconnected in the sidebar. `登录账号` (per-profile credentials + saved hint), `界面语言` (`中文`/`English`), `utun` & `~/.config/dodo-plus/` info, `启动时清理系统 DNS 缓存` switch, `重置界面状态` (keeps saved profiles) |
