# NetVisor `frontend/` UI Upgrade Roadmap & Interactive PoC Specifications

**Scope:** Exclusively `frontend/` (`c:\Users\prem\Network\frontend\`) and its existing `backend/` API contracts (`c:\Users\prem\Network\backend\`).  
**Baseline Stack:** React `18.3.1`, Vite `6.0.5`, Tailwind CSS `4.2.2` (`@tailwindcss/vite`), React Router `7.13.0`, Axios `1.7.9`, Socket.IO Client `4.8.1`, Chart.js `4.4.7`, Three.js `0.187.0`, Framer Motion `12.38.0`, Remixicon `4.9.1`, Vitest `5.0.0`.  
**Document Purpose:** Engineering-ready architecture audit (R1), verified external research and React 18 compatibility matrix (R2), and full surface-area production migration plan + M2 interactive PoC specifications (R3).

---

## Operating Rule

- A phase is complete only when it is implemented, tested, verified against real or deterministic runtime behavior, and ready to deploy without breaking existing functionality or backend contracts.
- Do not move to the next phase until the current phase has zero blocking bugs, zero ESLint errors, passing Vitest suites, and a clean Vite production build.
- Every external pattern or library adopted in this roadmap must be adapted to NetVisor's `ImmersionProvider` (`--nv-*` tokens), `utils/nvql.js`, `utils/intelTranslator.js`, and cookie-JWT/Socket.IO architecture — **never copy external repository code or visual mockups verbatim**.
- All upgrades must preserve 100% backward compatibility with existing `/api/v1/*` REST routes and Socket.IO events (`packet_event`, `alert_event`, `dashboard_update`, `device_event`, `dpi_event`).

---

## R1 — Current `frontend/` Architecture & Technical Audit

### 1.1 Stack & Baseline Health

| Check / Tool | Command | Current Result | Inspected Source & Findings |
|---|---|---|---|
| **Unit & Component Tests** | `npm test` (`vitest run`) | **PASS** (10 tracked files, 70 tests); pre-existing untracked `src/utils/pcapParser.test.js` currently fails `vitest run` (`1 failed | 72 passed`, exit `1`) | `frontend/package.json:11`, `frontend/vite.config.js:8-13` (`globals: true`, `environment: 'jsdom'`, `setupFiles: './src/test/setup.js'`, `css: false`). |
| **Production Build** | `npm run build` (`vite build`) | **PASS** (602 modules, `16.29s`) | `frontend/package.json:8`, `frontend/vite.config.js:14-39` (`manualChunks` for `three`, `charts`, `motion`, `router`, `network`; `chunkSizeWarningLimit: 800`). |
| **Linter** | `npm run lint` (`eslint .`) | **FAIL (exit 1)** (2 errors, 0 warnings) | `frontend/eslint.config.js:7-38` enables `react/jsx-runtime`; unused `import React` triggers `no-unused-vars` in `src/components/PacketInspector/VirtualizedPacketInspector.jsx:1` and `VirtualizedPacketInspector.test.jsx:1`. |
| **Unused Installed Deps** | `package.json` audit | Installed, **0 imports in `src/`** | `@tanstack/react-query` (`^5.101.4`), `zustand` (`^5.0.14`), `lucide-react` (`^1.16.0`); `src/providers/` and `src/store/` exist as empty directories. |
| **Type System** | — | Pure JS/JSX | No `tsconfig.json`; JSDoc/PropTypes omitted (`react/prop-types: "off"` in `eslint.config.js:31`). |

### 1.2 Exhaustive File-Mapped Architecture Inventory

#### A. Entry, Routing, Auth & Error Handling (`F1`, `F3`)
- **`src/main.jsx` (14 lines):** Mounts `ReactDOM.createRoot` -> `<React.StrictMode>` -> `<ErrorBoundary>` -> `<App />`; imports `./index.css` and `remixicon/fonts/remixicon.css`. Does not mount `QueryClientProvider` or `LazyMotion`.
- **`src/ErrorBoundary.jsx` (89 lines):** Exports `ErrorBoundary` class component displaying "System Failure Detected", collapsible `<details>` stack trace, and `window.location.reload()` recovery button.
- **`src/App.jsx` (118 lines):**
  - Wraps routes in `BrowserRouter` -> `ImmersionProvider` -> `AuthProvider` -> `Background`.
  - Exports default `App`; defines internal `ProtectedRoute` (`lines 31-40`), `HomeRedirect` (`42-44`), `RouteLoader` (`46-60`), `pageElement` (`62-68`).
  - Lazy-loads **all 17 pages** (`lines 14-30, 91`):
    - Public routes: `/login` (`LoginPage.jsx`, 261 lines), `/register` (`RegisterPage.jsx`, 214 lines).
    - Operational routes under `<ProtectedRoute />` (no `allowedRoles` guard) -> `<MainLayout />` (`lines 86-100`): `/dashboard` (`DashboardPage.jsx`), `/devices` (`DevicesPage.jsx`), `/user/:deviceIp` (`UserPage.jsx`), `/user/:deviceIp/web-activity` (`DpiActivityPage.jsx`), `/dpi` (inline `lazy(() => import('./pages/DpiDashboard.jsx'))` at `line 91`), `/apps` (`ApplicationsPage.jsx`), `/apps/:appName` (`ApplicationDevicesPage.jsx`), `/threats` (`ThreatsPage.jsx`), `/activity` (`ActivityPage.jsx`), `/agents` (`AgentMonitoringPage.jsx`), `/logs` (`LogsPage.jsx`), `/agents/:agentId` (`AgentDetailsPage.jsx`), `/vpn` (`VPNPage.jsx`), `/settings/appearance` (`ThemeStorePage.jsx`).
    - Admin-only route (`lines 103-105`): `/settings` (`SettingsPage.jsx`) gated by `<ProtectedRoute allowedRoles={ADMIN_ROLES} />` (`ADMIN_ROLES = ["org_admin", "super_admin"]` in `src/utils/roles.js:1`).
- **`src/context/AuthContext.jsx` (64 lines) & `src/context/auth-context.js` (9 lines) & `src/hooks/useAuth.js` (4 lines):** `AuthProvider` calls `authService.getCurrentUser()` (`GET /auth/me`) on mount (`line 40`), calls `ensureRealtimeConnection(true)` when authenticated (`line 18`), and listens to `window` `'netvisor:auth-expired'` (`lines 47-48`). Exposes `{ user, loading, isAdmin, refreshUser, logout }`.

#### B. Layout & Navigation (`F2`)
- **`src/components/Layout/MainLayout.jsx` (65 lines):** Manages `isCollapsed`, `isMobileNavOpen`, `isAlertPanelOpen`; composes `AppShell`, `Sidebar`, `Header`, `AlertPanel`.
- **`src/components/Layout/Sidebar.jsx` (102 lines) & `Sidebar.test.jsx` (67 lines):**
  - Renders 4 navigation groups (`Overview`, `Inventory`, `Investigation`, `Operations`) with `NavLink` items and theme `terminology` subtitles (`line 85`).
  - **`Sidebar.test.jsx` Hard Constraint (`lines 26-66`):** Test 1 asserts exact text nodes for `'Dashboard'`, `'Devices'`, `'Applications'`, `'Fleet'`, `'Web Inspection'`, `'Threats'`, `'Traffic'`, `'Logs'`, `'VPN'`, `'Appearance'`, `'Settings'`; Test 2 (non-admin) asserts those 10 operational labels exist AND `expect(screen.queryByText('Settings')).not.toBeInTheDocument()`. Any future route/nav additions (including M2 `/poc`) MUST preserve these exact 11 tested labels.
- **`src/components/Layout/Header.jsx` (185 lines):** Defines `routeMeta` (`lines 12-25`) for page title/subtitle resolution, renders `Breadcrumbs` (`48 lines`), `GlobalSearch`, `/health/status` 30s polling `StatusBadge` (`Operational`/`Degraded`, `lines 61-78`), alert drawer toggle, theme switcher dropdown, and user logout menu.
- **`src/components/Layout/GlobalSearch.jsx` (37 lines):** Basic `<form>` redirecting IPv4 matches to `/user/:ip` and all other text to `/devices?search=...`. Lacks `Cmd/Ctrl+K` shortcut, suggestions, or quick route/NVQL jumps.
- **`src/components/Layout/AlertPanel.jsx` (99 lines):** Slide-over `SidePanel` subscribing to Socket.IO `alert_event` (`line 19`), retaining up to 20 alerts in volatile component state (lost on close/refresh), with no click-to-inspect `ThreatDrawer`.
- **`src/components/Layout/Background.jsx` (129 lines):** Mounts `DeepSpace`, `SakuraParticles`, `CyberGrid`, `DigitalRain` (uses `setInterval(..., 33)` at `line 68` without `visibilityState` pause or `requestAnimationFrame`), `TokyoSkyline`, `Scanlines`, `Vignette`, and `ThreatStrobe`.

#### C. V2 Shared UI Primitives & Transition Wrappers (`F14`, `F1`, `F3`)
- **`src/components/V2/`:**
  - `AppShell.jsx` (28 lines): Grid shell (`rail`, `topbar`, `children`, `aside`, mobile overlay).
  - `AuthSurface.jsx` (76 lines): Split-card login/register shell with decorative orbs and trust bar.
  - `DataTable.jsx` (98 lines): Generic table using `<tr role="button" tabIndex={0}>` (`lines 66-73`); lacks sorting, column toggles, keyboard arrow navigation, and row virtualization.
  - `Tabs.jsx` (19 lines): Accessible `tablist`/`tab` bar (`aria-selected`); reads `{ value, label, icon }` and ignores `count`.
  - `GlassModal.jsx` (105 lines): Dialog (`confirm`/`alert`/`danger`) with Escape + backdrop close; lacks focus trap and `aria-describedby`.
  - `SidePanel.jsx` (43 lines): Slide-over `role="dialog"` drawer with Escape + backdrop close.
  - `ThreatDrawer.jsx` (106 lines): Translates threats via `intelTranslator.js`; hardcodes `color: '#fff'` at `line 42`.
  - `EvidenceDrawer.jsx` (101 lines): Visualizes connection flow + destination translation; hardcodes `color: '#fff'` at `lines 55, 66`.
  - `MetricCard.jsx` (40 lines), `PageHeader.jsx` (13 lines), `SectionCard.jsx` (16 lines), `StatusBadge.jsx` (8 lines), `Switch.jsx` (35 lines), `FilterBar.jsx` (7 lines), `EmptyState.jsx` (14 lines), `ErrorState.jsx` (40 lines), `InsightList.jsx` (41 lines), `TelemetryConfidence.jsx` (33 lines), `TimelineRow.jsx` (15 lines).
- **`src/components/UI/`:** `Skeletons.jsx` (46 lines: `StatGridSkeleton`, `TableSkeleton`, `DetailSkeleton`), `PageTransition.jsx` (29 lines: Framer Motion `motion.div` wrapper using 160ms `opacity`/`y` transition).

#### D. Dashboard, Charts & Topology (`F4`, `F5`)
- **`src/pages/DashboardPage.jsx` (611 lines):** Fans out 5 REST calls on load (`getStats`, `getDevices`, `getAlerts`, `getActivity`, `getAnalyticsOverview` at `lines 66-72`) + `getTrafficHistory` + 2 `useVisibilityPolling` intervals (`15s` and `2s` in `'second'` resolution) + 3 `useWebSocket` listeners (`packet_event`, `alert_event`, `dashboard_update`), executing synchronous `setActivity`/`setStats` on every socket frame (`lines 125-187`).
- **`src/components/Dashboard/DashboardMetrics.jsx` (33 lines):** Exports `SceneMetricCard`, `SeverityCard`.
- **`src/components/Dashboard/DashboardThreatFeed.jsx` (28 lines):** Exports `ThreatFeedItem`, `SystemStatusRow`.
- **`src/components/Dashboard/TrafficChart.jsx` (345 lines):** Custom SVG Catmull-Rom spline with crosshair scrubber (`lines 116-138`); mutates `tipEl.innerHTML` (`line 137`), hardcodes `color: '#fff'` (`lines 137, 211, 215`), and uses `preserveAspectRatio="none"` on a `680x160` `viewBox` (distorting circular nodes/text).
- **`src/components/Dashboard/ThreatDistributionChart.jsx` (122 lines):** Chart.js `Doughnut` themed via `useImmersion().palette`.
- **`src/components/Dashboard/TopologyGraph.jsx` (504 lines) & `TopologyGraph3D.jsx` (514 lines):** **Both currently orphaned** (unmounted from all routed pages). `TopologyGraph` maps devices positionally onto a hardcoded 13-slot `MOCK_NODES` array (`lines 5-19`) and toggles between a 2D SVG spoke radar and Three.js `TopologyGraph3D` (12-slot `MOCK_NODES` at `lines 4-17`, 45 particles at `line 227`).

#### E. Devices, DPI, Applications, Threats, Fleet & Logs (`F6`–`F12`)
- **`src/pages/DevicesPage.jsx` (405 lines):** Managed + BYOD inventory (`GET /devices/`, 5s poll + `device_event` WS).
- **`src/pages/UserPage.jsx` (613 lines):** 4-tab device workspace (`overview`, `applications`, `web`, `inspection`) polling `getDeviceProfile(deviceIp)` every 15s + `dpi_event` WS + `WebEvidenceDrawer` + `DpiSetupGuide` + DPI policy toggle (`POST /web/policies/:agentId`).
- **`src/pages/DpiDashboard.jsx` (443 lines) & `DpiActivityPage.jsx` (251 lines):** Global and per-device DPI consoles; `DpiCategoryChart.jsx` (114 lines, Chart.js horizontal `Bar`); `DpiSetupGuide.jsx` (268 lines); `WebEvidenceDrawer.jsx` (237 lines).
- **`src/pages/ApplicationsPage.jsx` (737 lines) & `ApplicationDevicesPage.jsx` (618 lines):** Product Apps vs Network Services + domain override `GlassModal` (`POST/DELETE /apps/overrides`) + per-app device coverage; backed by `src/utils/apps.js` (418 lines: `APP_VISUALS` + HSL generator).
- **`src/pages/ThreatsPage.jsx` (183 lines) & `VPNPage.jsx` (159 lines):** Unresolved high/critical alert list and client-side VPN filter + `ThreatDrawer`. Both read-only with no resolve/ack workflow or live search/filter controls.
- **`src/pages/ActivityPage.jsx` (303 lines):** Live flow table + `TrafficChart` + `TelemetryConfidence` + `EvidenceDrawer`.
- **`src/pages/LogsPage.jsx` (275 lines):** Server-paginated (50/page) flow table (`GET /logs/flows`, `GET /logs/stats`, CSV export). Does not mount `VirtualizedPacketInspector` or `EvidenceDrawer`.
- **`src/pages/AgentMonitoringPage.jsx` (637 lines) & `AgentDetailsPage.jsx` (212 lines):** Enrollment queue/history + agent fleet registry with CPU/RAM bars + agent detail telemetry (`heartbeat`, proxy/CA health, upload queue).

#### F. PacketInspector & NVQL (`F11`)
- **`src/components/PacketInspector/VirtualizedPacketInspector.jsx` (467 lines):** **Currently orphaned** (imported by zero routed pages). Implements a 3-pane Wireshark-style inspector (`NVQL` filter bar + quick presets, virtualized rows with fixed `ROW_HEIGHT = 32` at `line 4`, protocol dissection tree, 16-byte hex/ASCII dump with deterministic pseudo-bytes fallback at `lines 120-132`). Styled entirely with hardcoded `bg-slate-950`/`bg-slate-900`/`text-slate-200` Tailwind classes (`lines 165-462`), ignoring `--nv-*` and Immersion themes.
- **`src/utils/nvql.js` (355 lines):** Exports `NVQLTokenizer`, `NVQLParser`, `NVQL` (`compile`, `validate`). `FIELD_RESOLVERS` (`lines 25-40`) is module-private (not exported for UI autocomplete) and lacks fields for `application`/`app`, `risk.score`, `severity`, `management.mode`, `flow.direction`, and `network.scope`.

#### G. Immersion Engine, Themes & CSS Architecture (`F13`, `F16`)
- **`src/immersion/engine/`:** `ImmersionProvider.jsx` (133 lines), `ImmersionContext.js` (3 lines), `useImmersion.js` (10 lines). Persists `workspace_theme`, `performance_tier` (`minimal`/`standard`/`cinematic`), and `effects_*` flags in `localStorage`; sets `data-theme`, `data-performance`, and `data-effects-*` on `document.documentElement`; extracts CSS variables into `palette` after a `50ms` `setTimeout` (`lines 61-76`). `setThreatLevel` (`lines 16,109`) is never invoked anywhere in `src/`.
- **`src/config/themes.js` (328 lines):** Exports `THEMES` with **9 active themes**: `core`, `cyberpunk-tokyo`, `matrix-terminal`, `mecha-hud`, `anime-neon`, `space-station`, `tactical-military`, `retro-hacker`, `whiteboard-sketch`.
- **`src/immersion/renderers/` & `overlays/`:** `DeepSpace.jsx` (307 lines), `SakuraParticles.jsx` (110 lines), `CyberGrid.jsx` (25 lines), `Scanlines.jsx` (17 lines), `ThreatStrobe.jsx` (25 lines), `Vignette.jsx` (16 lines).
- **CSS Layering (`~6,700+` lines):**
  - `src/index.css` (1,749 lines): `@import "tailwindcss";` (`line 1`), `@source` (`line 2`), static `@theme` block with hardcoded hex values (`lines 4-13`), CSS imports (`lines 15-21`), legacy `:root` variables (`lines 23-63`), `:root[data-theme="light"]` (`lines 65-77`), **unlayered `* { margin: 0; padding: 0; box-sizing: border-box; }` (`lines 80-84`)**, and legacy v1 classes.
  - `src/styles/tokens.css` (803 lines): `--nv-*` semantic tokens + per-theme overrides (`tokens.css:78-198`, `whiteboard-sketch` wobbly borders `202-393`, `cyberpunk-tokyo` neon brackets `396-773`, `data-effects-*` disables `778-786`).
  - `src/styles/themes.css` (282 lines): `--color-*`, `--bg-gradient`, and `--cinematic-*` tokens (`lines 8-282`).
  - `src/styles/layout.css` (344 lines), `components.css` (3,676 lines), `base.css` (171 lines), `animations.css` (201 lines), `glass.css` (22 lines).
  - `src/pages/DpiDashboard.css` (72 lines): Orphaned stylesheet not imported by `DpiDashboard.jsx`.
- **`index.html` (20 lines):** Loads `Inter`, `JetBrains Mono`, `Architects Daughter`, `Orbitron`, `Rajdhani`; omits `IBM Plex Mono`, `Sora`, `Space Grotesk`, `Oswald`, and `VT323` referenced in `themes.js`.
- **Theme/Settings Pages:** `ThemeStorePage.jsx` (232 lines), `SettingsPage.jsx` (297 lines, admin-only).

#### H. Services, Realtime Socket.IO, Hooks & Utilities (`F15`)
- **`src/config/runtime.js` (19 lines):** `getApiBaseUrl` (`/api/v1`), `getSocketBaseUrl` (`/`).
- **`src/services/api.js` (335 lines):** Exports `authService`, `systemService`, `agentService`, default `api` (`withCredentials: true`, `XSRF-TOKEN` -> `X-XSRF-TOKEN`). Response interceptor (`lines 16-24`) emits `window` `'netvisor:auth-expired'` on 401 without attempting `POST /auth/refresh`. `getDeviceProfile` (`lines 146-259`) fans out 5 parallel calls including full `/devices/` and `/dashboard/activity?limit=250` on every 15s poll.
- **`src/socket.js` (97 lines):** Singleton Socket.IO client (`autoConnect: false`, `withCredentials: true`, `transports: ['websocket', 'polling']`).
- **`src/hooks/useWebSocket.js` (26 lines) & `useVisibilityPolling.js` (41 lines).**
- **Utilities (`src/utils/`):** `apps.js`, `dashboard.js`, `exportUtils.js` (`data:` URI CSV/JSON export), `intelTranslator.js`, `nvql.js`, `presentation.js`, `roles.js`, `sound.js` (Web Audio synthesizer), `telemetry.js`, `time.js`, `webEvidence.js`, `webNoise.js`.

---

### 1.3 Verified Bugs, Theme Leakage & UX Bottlenecks

| Severity | File & Line(s) | Symbol / Code | Verified Bug / Bottleneck & Operator Impact |
|---|---|---|---|
| **Blocker** | `src/components/PacketInspector/VirtualizedPacketInspector.jsx:1`, `.test.jsx:1` | `import React` | Triggers `no-unused-vars` ESLint errors (`react/jsx-runtime`), breaking `npm run lint` (`exit 1`). |
| **Critical** | `src/index.css:80-84`, `4-13` | `* { margin: 0; padding: 0; }`, static `@theme` | Unlayered `*` reset overrides Tailwind v4 `@layer utilities` (`p-*`, `m-*`), and static `@theme` hex colors ignore `ImmersionProvider` `data-theme` swaps. |
| **Critical** | `src/pages/DashboardPage.jsx:232` | `stats.active_threats ?? stats.high_risk_threats ?? 0` | Backend `live_telemetry_store.py:321` returns `high_risk`, so the "High Risk" KPI card renders `0` when active threats exist. |
| **Critical** | `src/pages/DashboardPage.jsx:212` | `item.total_bytes \|\| item.bytes \|\| item.bandwidth` | Backend `/dashboard/traffic-history` (`dashboard_service.py:211`) returns `byte_count`, so Traffic Pressure flatlines at `0` on initial/polled loads. |
| **High** | `src/pages/ActivityPage.jsx:128-131` | `handlePacketEvent` -> `updateTrafficChart(bytes)` | Overwrites the bytes/sec throughput chart point with a single packet's `byte_count`, creating artificial spikes. |
| **High** | `src/pages/DevicesPage.jsx:122` vs `GlobalSearch.jsx:17` | `useState('')` for `searchValue` | `DevicesPage` never reads `?search=` via `useSearchParams()`, breaking topbar `GlobalSearch` text queries. |
| **High** | `src/pages/ThreatsPage.jsx:91`, `VPNPage.jsx:81`, `AlertPanel.jsx:68` | `row.timestamp`, `alert.src_ip` | WS `alert_event` emits `time`/`score`/`src_ip` while REST `/alerts/` emits `timestamp`/`risk_score`/`device_ip`, causing blank/invalid timestamps and missing IPs. |
| **High** | `src/components/Dashboard/TopologyGraph.jsx:147-152` vs `TopologyGraph3D.jsx:407-412,449` | `activeFilter`, `MOCK_NODES`, `useEffect` deps | Passes `'High Risk'`/`'New Device'` while 3D checks `'HIGH'`/`'NEW'`; both cap at 12/13 `MOCK_NODES`; `TopologyGraph3D` re-creates `THREE.WebGLRenderer` on every filter/pause toggle (`line 449`). |
| **High** | `src/App.jsx:86-100` vs `backend/core/dependencies.py:177-189` | `<ProtectedRoute />` vs `require_org_admin` | `App.jsx` permits `operator`/`viewer` onto operational routes whose backend APIs require `org_admin`/`super_admin`, producing `403 Forbidden` failures. |
| **Medium** | `src/pages/ApplicationDevicesPage.jsx:235` | `setInterval(fetchDevices, 5000)` | Bypasses `useVisibilityPolling`, continuing network polling while browser tab is hidden. |
| **Medium** | `src/pages/AgentMonitoringPage.jsx:181-188` | `promptForReason` (`window.prompt()`) | Blocking native browser prompt for Approve/Reject/Revoke actions instead of an accessible `GlassModal` form matching `EnrollmentReviewRequest`. |
| **Medium** | `src/components/Dashboard/TrafficChart.jsx:137,211,215` | `tipEl.innerHTML`, `#fff`, `preserveAspectRatio="none"` | Imperative HTML string injection (XSS risk), hardcoded `#fff` invisible on light/sketch themes, and SVG aspect-ratio stretching. |
| **Medium** | `ThreatDrawer.jsx:42`, `EvidenceDrawer.jsx:55,66`, `DpiSetupGuide.jsx:27,54-178`, `VirtualizedPacketInspector.jsx:165-462` | Hardcoded `#fff`, `#374151`, `C:\Users\prem\...`, `bg-slate-950` | Severe theme leakage across `whiteboard-sketch` / `light` / Immersion themes and leaked developer-machine Windows paths in `DpiSetupGuide`. |
| **Medium** | `src/socket.js:58` | `if (!socket.connected)` | Omits `&& !socket.active`, triggering redundant `socket.connect()` calls when multiple `useWebSocket` hooks mount before handshake completes. |
| **Medium** | `src/pages/DpiActivityPage.jsx:167-172` & `V2/Tabs.jsx:1-19` | `filterTabs` `count` property | `DpiActivityPage` passes `count` on tabs, which `Tabs.jsx` never renders; `DpiDashboard.jsx:49-53` also lacks polling fallback and doesn't update `evidenceGroups` on live `dpi_event`. |
| **Medium** | `src/pages/DashboardPage.jsx:125`, `ActivityPage.jsx:120` | Synchronous `setState` in WS handlers | Reconciles React tables on every incoming `packet_event` / 500ms `dashboard_update`, risking frame drops under burst loads. |
| **Low** | `DataTable.jsx:66-73`, `GlassModal.jsx`, `Background.jsx:68`, `nvql.js:25-40`, `ImmersionProvider.jsx` | `<tr role="button">`, `setInterval(...,33)`, unexported `FIELD_RESOLVERS` | Invalid interactive `<tr>` semantics, missing modal focus trap, unthrottled `DigitalRain` interval, unused `setThreatLevel`, and missing `nvql.js` metadata export for autocomplete. |

---

## R2 — Verified External Research & NetVisor Adaptation Matrix

All external sources below were directly retrieved and inspected (`search_web` / official documentation / local engineering skills). **Adaptation Policy:** Architectural patterns and verified React 18-compatible primitives are adapted onto NetVisor's `--nv-*` token system, `ImmersionProvider`, `nvql.js`, and existing `/api/v1/*` contracts; external code and visual mockups are never copied verbatim.

### 2.1 Verified Open-Source GitHub Repositories (G1–G12)

| ID | Repository | Verified Reference | Verified Technical Pattern | NetVisor `frontend/` Adaptation |
|---|---|---|---|---|
| **G1** | **Cilium Hubble UI** (`cilium/hubble-ui`) | `https://github.com/cilium/hubble-ui` | React observability SPA coupling an interactive L3–L7 **Service Map** (allowed/dropped verdicts) with a synchronized sliding-window **Flow Table** and click-node-to-filter drilldown. | Couple NetVisor's 2D topology map to `LogsPage`/`ActivityPage` and `VirtualizedPacketInspector`: clicking a device/subnet injects `ip.addr == <ip>` into `nvql.js` and opens the split-pane inspector without page navigation. Preserve NetVisor's `telemetry.js` (`analysis_confidence`, `flow_direction`) and `intelTranslator.js`. |
| **G2** | **Grafana Scenes** (`grafana/scenes`) | `https://github.com/grafana/scenes` | Code-driven dashboard state (`urlSyncOptions`, `getUrlState()`, `updateFromUrl()`) providing bidirectional URL query-param sync for filters, variables, and time windows. | **Do not install `@grafana/scenes`** (unnecessary framework lock-in). Adapt only its **URL-sync pattern** via `useSearchParams` + Zustand `useInvestigationStore` so NVQL filters, time ranges, and selected flow/device IDs become shareable deep links. |
| **G3** | **XYFlow / React Flow + ELKjs** (`xyflow/xyflow`) | `https://github.com/xyflow/xyflow`, `https://reactflow.dev/`, `https://reactflow.dev/learn/troubleshooting/migrate-to-12` | `@xyflow/react` (`v12` and `v13.0.2`) supports React 18+, CSS-var theming (`@layer xyflow` in v13), `Controls`, `MiniMap`, and layered orthogonal auto-layout with `elkjs`. Note **v13** requires `zustand@5` (already in `package.json`) and splits `useStore` into `useNodesStore`/`useEdgesStore`/`useViewportStore`. | Replace `TopologyGraph.jsx`'s static 13-slot `MOCK_NODES` layout with `@xyflow/react` + dynamically imported `elkjs` grouped by subnet/management mode (`<1,000` nodes), embedding NetVisor `StatusBadge` and risk/VPN indicators inside custom React nodes. Keep `TopologyGraph3D` (`three`) as an opt-in 3D view. |
| **G4** | **Reagraph** (`reaviz/reagraph`) | `https://github.com/reaviz/reagraph`, `https://reagraph.dev/` | WebGL / Three.js network graph renderer (`GraphCanvas`). **Compatibility Finding:** Current Reagraph (`v4.32+`) depends on `@react-three/fiber@^9.6.1`, which requires **React 19** (`react-reconciler` mismatch with `react@18.3.1`). | **REJECTED for NetVisor React `18.3.1`.** Do not install `reagraph`; use `@xyflow/react` + `elkjs` with subnet clustering for 2D workflows and existing `three@^0.187.0` for 3D immersion. |
| **G5** | **Netdata** (`netdata/netdata`) | `https://github.com/netdata/netdata`, `https://learn.netdata.cloud/guides/monitor/anomaly-detection` | High-frequency 1s telemetry UI featuring **cross-chart cursor synchronization**, context-grouped metric rows, and **inline anomaly ribbons** directly on time-series canvases. | Adapt cross-chart cursor sync and threat/anomaly shading across `DashboardPage`, `DpiDashboard`, and `AgentDetailsPage` so hovering a throughput/drop spike aligns the exact timestamp across stacked charts. |
| **G6** | **Tailscale Service Design** (`tailscale/tailscale`) | `https://tailscale.com/kb/`, `https://tailscale.com/blog` | "Invisible Infrastructure" identity-first device rows: hostname, OS badge, last-seen, and direct-vs-relay tunnel status elevated above raw IPs. | Adapt in `DevicesPage`, `UserPage`, and `VPNPage`: lead rows with hostname + OS/management mode (`managed` vs `byod`) + path/tunnel state (`Direct` vs `VPN/Relay`) rather than raw IP/MAC-first columns. |
| **G7** | **Uptime Kuma** (`louislam/uptime-kuma`) | `https://github.com/louislam/uptime-kuma` | Socket.IO-driven monitor displaying discrete multi-tick **heartbeat bars** and compact uptime histories for instant connection-health scanning. | Adapt discrete recent-bucket heartbeat tick strips in React inside `AgentMonitoringPage`, `DevicesPage`, and the Header connection health popover backed by `socket.js` and `/health/status`. |
| **G8** | **TanStack Table & Virtual** (`TanStack/table`, `TanStack/virtual`) | `https://github.com/TanStack/table`, `https://github.com/TanStack/virtual`, `https://tanstack.com/table/latest/docs/framework/react/guide/virtualization` | Headless `@tanstack/react-table` v8 + `@tanstack/react-virtual` v3 (`useVirtualizer` with fixed row heights for streaming 60 FPS scrolling on 10k+ rows). | Upgrade `V2/DataTable.jsx` (and add `VirtualizedDataTable`) using CSS Grid rows + fixed `36px` row height for `LogsPage`, `ActivityPage`, `DpiActivityPage`, `ThreatsPage`, and `DevicesPage`, styled via `--nv-*` tokens. |
| **G9** | **cmdk** (`pacocoursey/cmdk`) | `https://github.com/pacocoursey/cmdk` | Composable accessible command palette (`cmdk@1.1.1`) bound to `Cmd/Ctrl+K` (`CommandDialog`, `CommandInput`, `CommandList`, `CommandGroup`, `CommandItem`). | Pair with `utils/nvql.js` and `App.jsx` routes to upgrade `GlobalSearch.jsx` into a `Cmd/Ctrl+K` **NVQL + Route + Theme Command Palette** respecting `ADMIN_ROLES` and `activeTheme.terminology`. |
| **G10** | **react-resizable-panels** (`bvaughn/react-resizable-panels`) | `https://github.com/bvaughn/react-resizable-panels` | Keyboard-accessible split-pane layouts (`v4.24.3`). **API Verification:** v4 renamed `<PanelGroup>` -> `<Group>`, `<PanelResizeHandle>` -> `<Separator>`, `direction` -> `orientation`, and requires `Panel`/`Separator` as direct children of `<Group>`. | Wrap `LogsPage`/`ActivityPage` + `VirtualizedPacketInspector` in a resizable Master-Detail workspace using v4's `<Group>`/`<Panel>`/`<Separator>` API, collapsing to `SidePanel` drawer on viewports `<768px`. |
| **G11** | **uPlot & Apache ECharts** (`leeoniya/uPlot`, `apache/echarts`) | `https://github.com/leeoniya/uPlot`, `https://leeoniya.github.io/uPlot/demos/sync-cursor.html`, `https://github.com/apache/echarts` | `uPlot@1.6.32` (~50 KB zero-dep Canvas 2D plotter) provides native `cursor: { sync: { key } }` crosshair locking at 60 FPS; `echarts` adds rich Sankey/heatmaps (~700 KB–1 MB uncompressed, requires LTTB downsampling). | Keep `chart.js` (`react-chartjs-2`) for lightweight donuts/bars (`ThreatDistributionChart`, `DpiCategoryChart`) and adopt lazy-loaded `uplot` for 1s streaming charts + synchronized telemetry strips without React re-renders. |
| **G12** | **shadcn/ui & Sonner** (`shadcn-ui/ui`, `emilkowalski/sonner`) | `https://github.com/shadcn-ui/ui`, `https://ui.shadcn.com/docs/tailwind-v4`, `https://github.com/emilkowalski/sonner` | Copy-owned Radix UI primitives styled with Tailwind v4 `@theme inline` CSS-variable mapping; `sonner@2.0.8` provides stackable swipe-dismissible toast notifications. | Map `--nv-*` tokens into `index.css` `@theme inline` so Radix Dialog/Popover, `cmdk`, and `sonner` `<Toaster />` inherit all 9 Immersion themes automatically. Never copy shadcn's default zinc/slate palette verbatim. |

### 2.2 Official Documentation & Web Platform Standards (D1–D5)

| ID | Standard / Docs | Verified Reference | Key Technical Findings & NetVisor Integration |
|---|---|---|---|
| **D1** | **React Flow + ELKjs** | `https://reactflow.dev/`, `https://reactflow.dev/learn/troubleshooting/migrate-to-12` | `@xyflow/react` requires `@xyflow/react/style.css` (wrapped in `@layer xyflow` in v13); `elkjs` (`~1.4 MB` raw) **must** be dynamically imported (`import('elkjs/lib/elk.bundled.js')`) and split into its own Vite chunk. |
| **D2** | **TanStack Table v8 + Virtual v3** | `https://tanstack.com/table/latest/docs/framework/react/guide/virtualization`, `https://tanstack.com/virtual/v3` | Pass `table.getRowModel().rows.length` into `useVirtualizer({ count, getScrollElement, estimateSize, overscan })`; fixed row height avoids `measureElement` layout thrashing under live WS bursts. |
| **D3** | **Tailwind CSS v4 `@theme inline` + `@layer base`** | `https://ui.shadcn.com/docs/tailwind-v4` | Unlayered `*` resets in `index.css:80-84` outrank `@layer utilities`; wrap reset in `@layer base { ... }` and replace static `@theme` hex values (`index.css:4-13`) with `@theme inline` referencing `var(--nv-*)` so Tailwind utilities respond dynamically to `ImmersionProvider`. |
| **D4** | **Motion v12 (`LazyMotion`)** | `https://motion.dev/`, `framer-motion@^12.38.0` | Using `<LazyMotion features={domAnimation} strict>` + `<m.div>` from already-installed `framer-motion@^12.38.0` reduces upfront animation runtime (~43 KB+ down to ~5 KB core). Pair with `layoutId` shared tab indicators, `<AnimatePresence mode="popLayout">`, and `useReducedMotion()`. |
| **D5** | **MDN / `web.dev` Native Platform APIs** | MDN / `web.dev` + `modern-web-guidance` | Use `content-visibility: auto` + `contain-intrinsic-size` strictly on **below-the-fold** sections (`DashboardPage`, `DpiDashboard`, `AuthSurface`), keep top persistent bars compact (`<12%` viewport height), and adopt native `<dialog>.showModal()`/`inert` or Radix top-layer focus trapping for modals. |

### 2.3 Reddit Community Consensus & Design Showcases (R1–R3, P1–P3)

| ID | Source | Verified Reference | Verified Consensus / Pattern & NetVisor Adaptation |
|---|---|---|---|
| **R1** | **`r/reactjs` — Topology Graphs** | `reddit.com/r/reactjs` | React Flow excels for `<1,000` interactive nodes containing React UI cards; DOM/SVG degrades past 5k–10k nodes. Group NetVisor nodes by subnet/VLAN/management mode to keep visible nodes `<500`. |
| **R2** | **`r/reactjs` — WebSocket Streaming Tables** | `reddit.com/r/reactjs` | Calling `setState` on every WS frame causes GC/reconciliation storms. Buffer frames in a **`useRef` ring buffer**, flush via **`requestAnimationFrame`** (or ~150ms batch), provide a **Live / Pause (`+N queued`)** toggle, use atomic Zustand selectors, and offload heavy NVQL parsing when needed. |
| **R3** | **`r/UI_Design`, `r/networking`, `r/homelab`, `r/sysadmin` — NOC UX** | `reddit.com` | Pass the **"Glance Test"** (status over raw numbers), avoid harsh `#000000` pure black in favor of stepped slate (`#0b0f19`–`#111827`), and reserve saturated semantic colors strictly for health/alerts. Refine NetVisor `core` theme contrast while keeping opt-in playful/cinematic themes in `ThemeStorePage`. |
| **P1** | **Dribbble Network Monitoring & NOC Showcases** | `https://dribbble.com/tags/network-monitoring` (George Railean, Fuselab Creative, Callour Studio, Pixelz) | Dark slate canvases, compact root-cause timelines, mini-maps on topology views, and single-screen anomaly-to-log drilldowns. Adapt layout hierarchy onto `--nv-*` tokens. |
| **P2** | **Pinterest Dark NOC / Cybersecurity Boards** | `https://www.pinterest.com` (`cybersecurity dashboard dark mode ui`, `SOC dashboard design dark`, `network topology map UI`) | Deep charcoal surfaces (`#04080B`–`#121824`), directional Bézier flow edges, hairline borders, and split-screen live log terminals. Adapt edge-verdict clarity and collapsible rail proportions. |
| **P3** | **Datadog Logs Explorer & Cloudflare Log/Network Analytics** | `https://docs.datadoghq.com/logs/explorer/`, `https://developers.cloudflare.com/logs/log-explorer/`, `https://developers.cloudflare.com/analytics/network-analytics/` | **Three-Zone Exploration Pattern**: (1) Top Query Bar with autocomplete, parsed `+`/`-` filter chips, time picker, URL sync; (2) Left collapsible Facets Sidebar; (3) Main Stream + non-destructive Right Split-Pane Inspector (`Summary`/`Attributes`/`JSON-Hex`) with hover **`+ Include` / `- Exclude` pivot buttons** on IP/port/protocol/SNI fields. |

### 2.4 Local Engineering Skills Consulted (`C:\Users\prem\.gemini\config\`)

1. **`modern-ui-engineering/SKILL.md`:** Industrial Utilitarian precision for telemetry (hairline `1px` borders, `tabular-nums font-mono` IPs/ports/bytes, 5 interactive states including `focus-visible`, WCAG 2.2 AA `4.5:1` contrast).
2. **`interactive-motion-engineering/SKILL.md`:** Composite-only 60/120 FPS transforms (`transform` + `opacity` only), spring physics (`stiffness: 450, damping: 30, mass: 0.8`), `layoutId` tab pills, and strict `prefers-reduced-motion` compliance.
3. **`agent-ux-human-centered-design/SKILL.md`:** **3-Tier Progressive Disclosure** (Tier 1 glancable status pill -> Tier 2 structured breakdown popover -> Tier 3 raw trace/recovery drawer) + **Blameless 4-Part Error Anatomy** (What happened, Why, Actionable Fix, Trace ID) + 100ms–150ms event batching.
4. **`clean-fsd-project-structure/SKILL.md`:** Incremental **FSD 2.1** unidirectional layering (`app` -> `pages` -> `widgets` -> `features` -> `entities` -> `shared`) enforced via `eslint-plugin-boundaries` in ESLint 9 flat config.
5. **`modern-web-guidance`:** Below-the-fold `content-visibility: auto`, compact top bars (`<12%` height), and top-layer `<dialog>`/`inert` overlay discipline.

### 2.5 React `18.3.1` + Vite `6.0.5` + Tailwind `4.2.2` Compatibility Matrix

| Package | Verified Version | React `18.3.1` Status | Vite `6.0.5` / Tailwind `4.2.2` Notes | Decision |
|---|---|---|---|---|
| `framer-motion` | `^12.38.0` (**installed**) | Compatible (`React 18` & `19`) | Already split into `'motion'` Rollup chunk (`vite.config.js:26`). | **Adopt `LazyMotion` + `domAnimation` + `m`** (Phase 1, 0 new deps). |
| `@tanstack/react-query` | `^5.101.4` (**installed**) | Compatible (`react >= 18`) | Wire via `src/providers/QueryProvider.jsx`; split `'query'` chunk. | **Adopt in Phase 1** (0 new deps). |
| `zustand` | `^5.0.14` (**installed**) | Compatible (`react >= 18`) | Wire in `src/store/` with atomic selectors & `useShallow`. | **Adopt in Phase 1** (0 new deps). |
| `lucide-react` | `^1.16.0` (**installed**) | Compatible (`react >= 16.5`) | Tree-shakable ESM; keep `remixicon` primary or consolidate icons gradually. | **Keep optional / consolidate** (0 new deps). |
| `sonner` | `2.0.8` | Compatible (`^18.0.0 \|\| ^19.0.0`) | Theme `<Toaster />` from `useImmersion()`. | **Add in Phase 1** for non-blocking notifications. |
| `@tanstack/react-table` | `v8.x` | Compatible (`react >= 18`) | Headless; CSS Grid + `--nv-*` tokens. | **Add in Phase 2** (~15 KB gz combined with Virtual). |
| `@tanstack/react-virtual` | `v3.x` | Compatible (`react >= 18`) | Fixed row heights for 60 FPS streaming tables. | **Add in Phase 2** (M2 PoC can use a zero-dep fixed-row virtualizer matching its API). |
| `cmdk` | `1.1.1` | Compatible (React 18 native) | Style via `@theme inline` `--nv-*` tokens. | **Add in Phase 2** (with `@radix-ui/react-dialog`). |
| `@radix-ui/react-dialog` / `react-popover` | `1.x` | Compatible (`^16.8–^19.0`) | WCAG focus-trapped overlays styled via `@theme inline`. | **Add in Phase 2**. |
| `react-resizable-panels` | `4.24.3` | Compatible (`^18.0.0 \|\| ^19.0.0`) | **v4 API:** `Group`, `Panel`, `Separator`, `orientation` (not `PanelGroup`). | **Add in Phase 2** (mobile fallback to `SidePanel`). |
| `@xyflow/react` | `13.0.2` (or `12.x`) | Compatible (`react >= 18`); v13 requires `zustand@5` | v13 wraps CSS in `@layer xyflow` for clean Tailwind v4 cascade. | **Add in Phase 3** (split `'topology'` Vite chunk). |
| `elkjs` | `0.9.x` / `0.10.x` | Framework-agnostic | ~1.4 MB raw; **MUST** dynamic `import('elkjs/lib/elk.bundled.js')`. | **Add in Phase 3** (lazy-loaded). |
| `uplot` | `1.6.32` | Framework-agnostic (Canvas 2D) | ~50 KB minified; `useRef` + `ResizeObserver` wrapper. | **Add in Phase 3** for 1s cursor-synced timelines. |
| `eslint-plugin-boundaries` | `7.4.5` | DevDep (ESLint 9 flat config) | Supports `eslint.config.js` flat config natively. | **Add in Phase 4** for incremental FSD enforcement. |
| `reagraph` | `4.32+` | **INCOMPATIBLE** (`@react-three/fiber@^9.6.1` requires React 19) | Peer/runtime conflict with `react@18.3.1`. | **REJECTED** on React 18.3.1. |

---

## R3 — Full Surface-Area Production Upgrade Roadmap

### 3.1 Phased Migration Plan (Phases 0–4)

#### Phase 0: Quick Bug, Lint, CSS Cascade & Contract Fixes

##### Goal
Eliminate baseline ESLint failures, Tailwind v4 cascade hazards, hardcoded light/dark color leakage, and verified REST/WS field mismatches across existing pages with zero breaking API changes.

##### Target Files
- `frontend/src/components/PacketInspector/VirtualizedPacketInspector.jsx` & `VirtualizedPacketInspector.test.jsx`
- `frontend/src/index.css`, `frontend/src/styles/tokens.css`, `frontend/index.html`
- `frontend/src/socket.js`, `frontend/src/utils/telemetry.js`, `frontend/src/utils/nvql.js`
- `frontend/src/pages/{DashboardPage,ActivityPage,DevicesPage,ApplicationDevicesPage,ThreatsPage,VPNPage,DpiActivityPage,DpiDashboard,AgentMonitoringPage}.jsx`
- `frontend/src/components/Layout/AlertPanel.jsx`, `frontend/src/components/V2/{Tabs,ThreatDrawer,EvidenceDrawer}.jsx`, `frontend/src/components/Dashboard/{TrafficChart,TopologyGraph,TopologyGraph3D}.jsx`, `frontend/src/components/DPI/DpiSetupGuide.jsx`

##### Checklist
- [ ] **Fix ESLint gate (`F16`):** Remove unused `import React` in `VirtualizedPacketInspector.jsx:1` and `VirtualizedPacketInspector.test.jsx:1`.
- [ ] **Fix Tailwind v4 cascade & theme leakage (`F13`, `F16`):** Wrap `index.css:80-84` reset (`* { margin: 0; padding: 0; box-sizing: border-box; }`) inside `@layer base { ... }`. Replace static `@theme` hex values (`index.css:4-13`) with `@theme inline` mapped to `var(--nv-*)` tokens. Remove orphaned `DpiDashboard.css` or migrate any needed classes to `components.css`. Load missing theme fonts (`IBM Plex Mono`, `Sora`, `Space Grotesk`, `Oswald`, `VT323`) or fallback cleanly in `index.html`.
- [ ] **Fix Dashboard KPI & Traffic flatline (`F4`):** Update `DashboardPage.jsx:232` to read `stats.high_risk ?? stats.active_threats ?? stats.high_risk_threats ?? 0`, and `DashboardPage.jsx:212` to read `item.byte_count ?? item.total_bytes ?? item.bytes ?? item.bandwidth ?? 0`. Remove dead `bandwidth_bytes` mutation at `DashboardPage.jsx:130`.
- [ ] **Fix ActivityPage single-packet spike (`F10`):** Remove raw packet `bytes` injection into `updateTrafficChart(bytes)` at `ActivityPage.jsx:128-131` (accumulate into the active time bucket or rely on `/dashboard/traffic-history` ticks).
- [ ] **Fix `GlobalSearch` -> `DevicesPage` disconnect (`F2`, `F6`):** Sync `DevicesPage.jsx:122` `searchValue` with `useSearchParams().get('search') || ''`.
- [ ] **Normalize WS vs REST Alert & Flow Schemas (`F9`, `F15`):** Add `normalizeAlertEvent()` and `normalizeFlowEvent()` in `src/utils/telemetry.js` reconciling `timestamp`/`time`, `risk_score`/`score`, `device_ip`/`src_ip`, and `byte_count`/`size`/`bytes`. Apply across `ThreatsPage.jsx:91`, `VPNPage.jsx:81`, `AlertPanel.jsx:68`, `DashboardPage.jsx`, and `ActivityPage.jsx`.
- [ ] **Fix `TopologyGraph` / `TopologyGraph3D` enum & WebGL re-init (`F5`):** Align `activeFilter` values (`'HIGH'`/`'NEW'` vs `'High Risk'`/`'New Device'`) and move `activeFilter`/`isMotionPaused` out of `TopologyGraph3D.jsx:449`'s WebGL `useEffect` dependency array into refs.
- [ ] **Fix Polling, Tabs & Socket guards (`F2`, `F7`, `F8`, `F15`):** Replace raw `setInterval` in `ApplicationDevicesPage.jsx:235` with `useVisibilityPolling`; fix `socket.js:58` (`if (!socket.connected && !socket.active)`); render `count` badge in `V2/Tabs.jsx` for `DpiActivityPage.jsx:167-172`; add visibility polling fallback in `DpiDashboard.jsx`.
- [ ] **Fix Theme Leakage & Imperative DOM/Prompts (`F4`, `F7`, `F9`, `F12`, `F14`):** Replace `tipEl.innerHTML` (`TrafficChart.jsx:137`) with declarative React state and remove `preserveAspectRatio="none"` distortion; replace `#fff` and light hex colors in `TrafficChart`, `ThreatDrawer:42`, `EvidenceDrawer:55,66`, and `DpiSetupGuide:27,54-178` with `var(--nv-text)`/`var(--nv-surface-strong)`/`palette.text`; replace hardcoded local Windows paths in `DpiSetupGuide.jsx:107,165` with configurable/relative runtime examples; replace `window.prompt()` in `AgentMonitoringPage.jsx:181-188` with a validated `GlassModal` review form (`review_reason` required).
- [ ] **Export NVQL Field Metadata (`F11`):** Export `NVQL_FIELDS` from `src/utils/nvql.js` and add `application`/`app`, `risk.score`, `severity`, `management.mode`, `flow.direction`, and `network.scope` resolvers.

##### Verification
- `cd frontend && npm run lint` -> exits `0` (0 errors, 0 warnings).
- `cd frontend && npm test` -> all existing 10 test files + new unit tests for `normalizeAlertEvent`, `normalizeFlowEvent`, `DevicesPage` `?search=`, and `AgentMonitoringPage` modal pass.
- `cd frontend && npm run build` -> succeeds cleanly with zero CSS PostCSS `@import` warnings.
- Manual/headless check across `core`, `cyberpunk-tokyo`, and `whiteboard-sketch` themes confirms zero invisible `#fff` text in `TrafficChart`, `ThreatDrawer`, `EvidenceDrawer`, and `DpiSetupGuide`.

##### Exit Criteria
- `npm run lint`, `npm test`, and `npm run build` all pass cleanly.
- Dashboard KPIs, Traffic Pressure chart, `GlobalSearch` -> `/devices?search=`, WS alert timestamps, and Agent enrollment modal operate accurately across dark and light themes.

---

#### Phase 1: Design System Token Bridge, `QueryProvider`, Ring-Buffer Store, Motion Hygiene & Search/Toast Foundation

##### Goal
Activate installed-but-unused `@tanstack/react-query` and `zustand`, eliminate Socket.IO per-frame reconciliation storms via a `useRef` ring buffer + `rAF`/batched flush, optimize Framer Motion bundle overhead with `LazyMotion`, and establish WCAG-compliant visual hierarchy and toast notifications.

##### Target Files
- `frontend/src/providers/QueryProvider.jsx` (new), `frontend/src/store/useTelemetryStreamStore.js` (new), `frontend/src/store/useInvestigationStore.js` (new)
- `frontend/src/App.jsx`, `frontend/src/main.jsx`, `frontend/vite.config.js`
- `frontend/src/styles/{tokens,themes,components,layout,glass}.css`, `frontend/src/index.css`
- `frontend/src/components/UI/PageTransition.jsx`, `frontend/src/components/Layout/Background.jsx`
- `frontend/src/components/V2/{DataTable,GlassModal,SidePanel}.jsx`, `frontend/src/immersion/engine/ImmersionProvider.jsx`
- `frontend/src/services/api.js`, `frontend/src/hooks/useWebSocket.js`

##### Checklist
- [ ] **Tailwind v4 `@theme inline` & Industrial Telemetry Tokens (`F13`, `F16`):** Complete semantic mapping in `index.css` (`--color-background`, `--color-surface`, `--color-surface-elevated`, `--color-border`, `--color-text`, `--color-accent`, `--color-success`, `--color-warning`, `--color-danger` -> `var(--nv-*)`), add `tabular-nums font-mono` utility classes for IP/port/byte cells, refine `core` slate elevation (avoiding `#000000` black on dense tables), and apply `content-visibility: auto; contain-intrinsic-size: 0 360px;` strictly to below-the-fold sections in `DashboardPage`, `DpiDashboard`, and `AuthSurface`.
- [ ] **`QueryProvider` Activation (`F1`, `F15`):** Create `src/providers/QueryProvider.jsx` (`QueryClient` with `staleTime: 10_000`, `retry: 1`, `refetchOnWindowFocus: false`), clear cache on `'netvisor:auth-expired'`, mount inside `App.jsx`, and split `'query'` + `'state'` chunks in `vite.config.js`. Optimize `systemService.getDeviceProfile(deviceIp)` (`api.js:146-259`) to read shared React Query caches (`['devices']`, `['activity']`) rather than redundantly refetching 250 activity rows every 15s.
- [ ] **Ring-Buffer Stream Store & URL-Synced Investigation Store (`F2`, `F4`, `F10`, `F11`, `F15`):**
  - Implement `useTelemetryStreamStore.js` (Zustand v5) backed by a module/ref-scoped ring buffer (2,000-row capacity) fed by `socket.js` (`packet_event`, `alert_event`, `device_event`, `dpi_event`), flushing via `requestAnimationFrame` / 150ms batching with `isPaused`, `queuedCount`, `droppedCount`, and heartbeat RTT/status tracking.
  - Implement `useInvestigationStore.js` (adapted from Grafana Scenes URL-sync pattern) keeping NVQL filter chips, time window, and selected flow/device ID synchronized with `useSearchParams()`.
  - Wire `ImmersionProvider.setThreatLevel` dynamically to live `alert_event` critical/elevated thresholds.
- [ ] **Motion Hygiene & Renderers (`F1`, `F13`, `F16`):** Wrap `App.jsx` in `<LazyMotion features={domAnimation} strict>`, migrate `PageTransition.jsx` from `motion.div` to `m.div` honoring `useReducedMotion()` and `animationsEnabled`, and convert `Background.jsx:68` (`DigitalRain`) from `setInterval(..., 33)` to visibility-aware `requestAnimationFrame`.
- [ ] **Toasts & V2 Accessibility (`F14`):** Install `sonner@2.0.8` and mount `<Toaster />` synced to `themeId`; add `focus-visible` outlines, focus trapping + `aria-describedby` in `GlassModal.jsx` and `SidePanel.jsx`, and valid button/cell focus semantics in `DataTable.jsx`.

##### Verification
- `npm run lint && npm test && npm run build` pass; verify Rollup bundle analyzer/output confirms reduced initial `motion` chunk and separated `query`/`state` chunks.
- Unit tests verify `useTelemetryStreamStore` ring-buffer capping (2,000 items), pause/queue accumulation, and batched flush without per-packet store mutations.

##### Exit Criteria
- React Query and Zustand stores are mounted and actively serving `DashboardPage`/`ActivityPage` streams with zero per-frame React thrashing.
- All themes (`core` through `whiteboard-sketch`) render consistent surfaces across V2 primitives and Sonner toasts.

---

#### Phase 2: High-Throughput Virtualized Tables, `Cmd+K` Tokenized NVQL Bar & Resizable `PacketInspector` Split Pane

##### Goal
Upgrade high-volume investigation workflows (`LogsPage`, `ActivityPage`, `DpiActivityPage`, `ThreatsPage`, `DevicesPage`, `GlobalSearch`) into a Datadog/Cloudflare/Hubble-inspired 3-zone analytical workspace with 60 FPS virtualization, `Cmd+K` navigation, and non-destructive split-pane packet inspection.

##### Target Files
- `frontend/package.json` (add `@tanstack/react-table`, `@tanstack/react-virtual`, `cmdk@1.1.1`, `@radix-ui/react-dialog`, `@radix-ui/react-popover`, `react-resizable-panels@4.24.3`)
- `frontend/src/components/Layout/{GlobalSearch,Header,AlertPanel}.jsx`
- `frontend/src/components/V2/{DataTable,ThreatDrawer,EvidenceDrawer}.jsx`
- `frontend/src/components/PacketInspector/VirtualizedPacketInspector.jsx`
- `frontend/src/pages/{LogsPage,ActivityPage,DpiActivityPage,ThreatsPage,VPNPage,DevicesPage,UserPage}.jsx`

##### Checklist
- [ ] **Virtualized `DataTable` (`F6`, `F9`, `F10`, `F11`):** Build `VirtualizedDataTable` (or upgrade `DataTable.jsx`) with `@tanstack/react-table` v8 + `@tanstack/react-virtual` v3 using CSS Grid rows (`36px` fixed row height for streaming tables), column sorting, column visibility toggles, and `Live / Pause (+N queued)` toolbar controls connected to `useTelemetryStreamStore`.
- [ ] **Unified `Cmd+K` Command Palette & Tokenized NVQL Query Bar (`F2`, `F6`, `F11`):**
  - Upgrade `GlobalSearch.jsx` with `cmdk@1.1.1` + `@radix-ui/react-dialog` supporting `Cmd/Ctrl+K`, role-aware route jumps (respecting `ADMIN_ROLES` and `activeTheme.terminology`), live device/app lookup, theme switching (`changeTheme`), stream pause/resume, and NVQL presets.
  - Upgrade `LogsPage.jsx` and `ActivityPage.jsx` filter bars into a **Tokenized NVQL Query Bar** powered by `NVQL.validate`/`NVQL.compile` (`utils/nvql.js`), rendering editable `+ Include` / `- Exclude` filter chips, field/operator autocomplete (`NVQL_FIELDS`), and `?nvql=` URL sync.
- [ ] **Resizable `PacketInspector` Split Pane & Hover Pivots (`F10`, `F11`, `F9`):**
  - Re-theme `VirtualizedPacketInspector.jsx` completely with `--nv-*` tokens (eliminating `bg-slate-950`/`text-slate-200`).
  - Embed `VirtualizedPacketInspector` inside `LogsPage.jsx` and `ActivityPage.jsx` using `react-resizable-panels@4.24.3` (`<Group orientation="horizontal">`, `<Panel>`, `<Separator>` — falling back to `SidePanel` drawer on `<768px` viewports).
  - Add Datadog/Cloudflare-style hover **`+` Include / `-` Exclude NVQL pivot buttons** on `src_ip`, `dst_ip`, `dst_port`, `protocol`, `dns_query`, and `tls_sni` inside `VirtualizedPacketInspector`, `EvidenceDrawer`, and `ThreatDrawer`.
- [ ] **AlertPanel & Threats/VPN Triage Controls (`F2`, `F9`):** Add search, severity filter pills, WS live/pause toggle, and click-to-open `ThreatDrawer` inside `AlertPanel.jsx`, `ThreatsPage.jsx`, and `VPNPage.jsx`.

##### Verification
- `npm run lint && npm test && npm run build` pass.
- Component/integration tests verify keyboard `Cmd/Ctrl+K` palette open/filter/escape, tokenized NVQL chip insertion/negation + `?nvql=` URL sync, 5,000-row virtualized scroll rendering <50 DOM rows, and `PacketInspector` `+`/`-` pivot updates.

##### Exit Criteria
- Analysts can filter, pause, inspect raw packet hex/dissection, and pivot NVQL clauses in a single split-pane workspace on `/logs` and `/activity` without losing scroll position.

---

#### Phase 3: Coupled 2D Subnet Topology, Crosshair-Synced Streaming Charts & Fleet/DPI Identity Modernization

##### Goal
Replace the orphaned `MOCK_NODES` topology with a live subnet-grouped 2D map coupled to NVQL/flow inspection, adopt high-throughput crosshair-synchronized time-series charts, and modernize Fleet/Device/DPI rows using Tailscale and Uptime Kuma patterns.

##### Target Files
- `frontend/package.json` (add `@xyflow/react@13.0.2`, `elkjs`, `uplot@1.6.32`)
- `frontend/vite.config.js` (add `'topology'` and `'uplot'` manual chunks)
- `frontend/src/components/Dashboard/{TopologyGraph,TopologyGraph3D,TrafficChart}.jsx`
- `frontend/src/components/Charts/StreamingTimeSeries.jsx` (new)
- `frontend/src/pages/{DashboardPage,DevicesPage,UserPage,DpiDashboard,ApplicationsPage,ApplicationDevicesPage,AgentMonitoringPage,AgentDetailsPage,VPNPage}.jsx`

##### Checklist
- [ ] **Coupled 2D Subnet Topology + Optional 3D Mode (`F5`, `F6`):**
  - Replace `TopologyGraph.jsx` `MOCK_NODES` with `@xyflow/react` + lazy-loaded `elkjs` (`import('elkjs/lib/elk.bundled.js')`) computing layered orthogonal layouts grouped by subnet/management mode (`<500` visible nodes via subnet collapse).
  - Drive nodes/edges from real `/devices/` + `/analytics/overview` (`top_conversations`) + live `packet_event`/`alert_event` verdicts.
  - Render Tailscale-inspired custom React device nodes (hostname, IP, management/OS badge, risk/VPN pill) with animated directional verdict edges and **Hubble-style click-node-to-filter** coupling to `useInvestigationStore` (`ip.addr == <ip>`).
  - Mount the 2D/3D topology switcher back onto `DashboardPage` (or dedicated topology drawer/card) keeping `TopologyGraph3D` (`three`) as an opt-in 3D toggle.
- [ ] **Crosshair-Synced Streaming Charts (`F4`, `F7`, `F12`):**
  - Build `<StreamingTimeSeries />` wrapping `uplot@1.6.32` via `useRef` + `ResizeObserver` + `useImmersion().palette`, supporting Netdata-style `cursor: { sync: { key } }` and shaded anomaly/threat bands.
  - Apply stacked synchronized rows (Throughput, Drops/Errors, Threat/DPI Volume) on `DashboardPage` (`second` resolution), `DpiDashboard`, and `AgentDetailsPage`, while retaining `chart.js` for `ThreatDistributionChart` and `DpiCategoryChart`.
- [ ] **Identity-First Device/VPN Rows & Fleet Heartbeat Ticks (`F6`, `F7`, `F8`, `F12`):**
  - Upgrade `DevicesPage`, `UserPage`, and `VPNPage` rows to lead with identity (hostname, OS, `managed`/`byod`, `Direct` vs `VPN/Relay` path badge) above raw IPs.
  - Add Uptime-Kuma-style discrete heartbeat tick strips to `AgentMonitoringPage`, `DevicesPage`, and Header connection health popover.
  - Consolidate `ApplicationsPage` / `ApplicationDevicesPage` polling under React Query + `useVisibilityPolling`.

##### Verification
- `npm run lint && npm test && npm run build` pass; confirm `elkjs` and `uplot` load as separate async Rollup chunks (zero impact on `/login` initial bundle).
- Verify 2D topology node click updates NVQL filter state and synchronized `uplot` charts scrub together at 60 FPS with synthetic and live telemetry.

##### Exit Criteria
- Topology uses live device/conversation data with zero `MOCK_NODES` caps; streaming charts synchronize crosshairs without React re-render overhead.

---

#### Phase 4: Auth Silent Refresh, RBAC Alignment, Fleet/Admin Lifecycle, Unused Hook Adoption & FSD/Test Hardening

##### Goal
Close security/session UX gaps (`POST /auth/refresh`, RBAC parity, mTLS certificates & SHA-256 audit chain UIs), adopt `GET /dashboard/bundle` and `GET /devices/{id}/risk`, and enforce incremental FSD architecture boundaries and E2E browser quality gates.

##### Target Files
- `frontend/eslint.config.js` (add `eslint-plugin-boundaries@^7.4.5`)
- `frontend/src/services/api.js`, `frontend/src/context/AuthContext.jsx`, `frontend/src/App.jsx`
- `frontend/src/pages/{DashboardPage,UserPage,SettingsPage,AgentMonitoringPage}.jsx`
- `frontend/src/components/Layout/Header.jsx` (3-tier Connection Health Pill)
- `frontend/src/shared/`, `entities/`, `features/`, `widgets/` (incremental FSD slices for new/refactored domains)

##### Checklist
- [ ] **Proactive Silent Session Refresh (`F1`, `F15`):** Implement proactive pre-expiry `POST /api/v1/auth/refresh` scheduling (~25 minutes, *before* the 30-minute `XSRF-TOKEN` cookie `max_age` in `backend/api/auth.py:114` expires and triggers CSRF `403`) plus single-flight 401 refresh retry with `'netvisor:auth-expired'` fallback.
- [ ] **RBAC Alignment (`F1`):** Either restrict operational routes in `App.jsx:86-100` to `ADMIN_ROLES` (`org_admin`, `super_admin`) to match `backend/core/dependencies.py:177-189`, OR pair with an explicit backend task expanding read-only routes to `require_org_scoped_role("viewer", "operator", "org_admin", "super_admin")` (documented as out-of-band backend dependency if chosen).
- [ ] **Adopt Unused Backend Telemetry & Security Hooks (`F4`, `F6`, `F12`, `F13`, `F15`):**
  - Replace `DashboardPage.jsx:66-72`'s 5-call fan-out with `GET /api/v1/dashboard/bundle` (3s org cache).
  - Surface `GET /api/v1/devices/{device_id}/risk` reasons on `UserPage.jsx` and `ThreatDrawer`.
  - Surface `GET /api/v1/health/workers` and `GET /api/v1/health/ready` in `Header` 3-Tier Blameless Health Pill and `SettingsPage`.
  - Add admin-only tabs/sections in `SettingsPage.jsx` / `AgentMonitoringPage.jsx` for mTLS certificate lifecycle (`GET /admin/certificates`, `/ca`, `/revocations`, `POST /revoke`) and SHA-256 hash-chain audit verification (`GET /admin/audit/verify`, `/tip`, `/logs`).
  - Surface `gateways_summary` and `fleet_summary` from `dashboard/overview` / `dashboard/bundle` in `AgentMonitoringPage` and `Header` health popover.
- [ ] **Incremental FSD Boundaries & Test/Browser Hardening (`F16`):** Configure `eslint-plugin-boundaries` in `eslint.config.js` for new `shared`/`entities`/`features`/`widgets` directories, expand Vitest coverage across stores/providers/tables/palettes, and run Playwright/headless browser verification across all 9 Immersion themes (`core`, `cyberpunk-tokyo`, `whiteboard-sketch`, etc.) with zero console/runtime errors.

##### Verification
- `npm run lint && npm test && npm run build` pass with zero errors/warnings.
- Integration test confirms proactive `POST /auth/refresh` succeeds with valid `X-XSRF-TOKEN` header before cookie expiry.
- Admin settings audit/certificate views and worker readiness indicators render cleanly against backend responses.

##### Exit Criteria
- All 16 `frontend/` surface areas (`F1`–`F16`) are migrated, test-covered, theme-consistent, and verified with zero regressions.

---

### 3.2 Full Surface-Area Coverage Matrix (`F1`–`F16`)

| ID | Feature / Surface Area (`PROJECT.md`) | Exact Target Files (`frontend/src/...`) | Phase(s) | Library / Pattern Choice | Concrete Acceptance Criteria |
|---|---|---|---|---|---|
| **F1** | App Shell, Routing, Auth/RBAC Guard & ErrorBoundary | `App.jsx`, `main.jsx`, `ErrorBoundary.jsx`, `context/AuthContext.jsx`, `hooks/useAuth.js`, `components/V2/AppShell.jsx`, `components/UI/PageTransition.jsx`, `providers/QueryProvider.jsx` | P0, P1, P4 | `LazyMotion` (`domAnimation` + `m`), `@tanstack/react-query`, proactive `POST /auth/refresh`, `App.jsx` RBAC alignment | `QueryClientProvider` + `LazyMotion` active; `/poc` lazy route mounted safely; proactive refresh prevents silent 401/403 expiry; `App.jsx` role guards match backend RBAC. |
| **F2** | Layout Navigation, Topbar, Breadcrumbs, GlobalSearch & AlertPanel | `components/Layout/{MainLayout,Sidebar,Header,Breadcrumbs,GlobalSearch,AlertPanel,Background}.jsx` | P0, P1, P2, P4 | `cmdk@1.1.1` + Radix Dialog, 3-Tier Blameless Health Pill, `rAF` `DigitalRain` | `Sidebar.test.jsx` 11-label assertions stay green; `Cmd+K` jumps routes/devices/NVQL; `AlertPanel` normalizes `time`/`src_ip` and opens `ThreatDrawer`; Header shows 3-tier WS/worker health. |
| **F3** | Auth Pages (`/login`, `/register`) | `pages/LoginPage.jsx`, `pages/RegisterPage.jsx`, `components/V2/AuthSurface.jsx` | P1 | `@theme inline` `--nv-*` tokens, `content-visibility: auto` below fold, `focus-visible` states | Auth forms inherit all 9 Immersion themes cleanly, pass WCAG 2.2 AA contrast, and show non-blocking `sonner` feedback on error/logout. |
| **F4** | Primary SOC Dashboard (`/dashboard`) & Charts | `pages/DashboardPage.jsx`, `components/Dashboard/{DashboardMetrics,DashboardThreatFeed,ThreatDistributionChart,TrafficChart}.jsx`, `components/Charts/StreamingTimeSeries.jsx` | P0, P1, P3, P4 | `GET /dashboard/bundle`, `uplot@1.6.32` cursor sync, declarative React tooltip, `chart.js` donuts | KPI reads `high_risk`; chart reads `byte_count`; `TrafficChart` drops `innerHTML` & `#fff`; `second` mode uses cursor-synced `uplot` fed by ring buffer. |
| **F5** | Network Topology Visualization (`TopologyGraph` / `TopologyGraph3D`) | `components/Dashboard/{TopologyGraph,TopologyGraph3D}.jsx` | P0, P3 | `@xyflow/react` + dynamic `elkjs` subnet layout + opt-in `three` 3D mode | `MOCK_NODES` replaced by live `/devices/` + `top_conversations`; filter enum `'HIGH'`/`'NEW'` aligned; WebGL renderer not destroyed on filter/pause; click-node filters NVQL. |
| **F6** | Devices Inventory & User/Device 360 Workspace (`/devices`, `/user/:deviceIp`) | `pages/DevicesPage.jsx`, `pages/UserPage.jsx` | P0, P1, P2, P3, P4 | `?search=` URL sync, Tailscale identity rows, React Query shared cache, `GET /devices/{id}/risk` | `/devices?search=...` from `GlobalSearch` filters immediately; `getDeviceProfile` uses Query cache instead of full 250-row refetch; `UserPage` surfaces `devices/{id}/risk` reasons. |
| **F7** | Deep Packet Inspection (`/dpi`, `/user/:deviceIp/web-activity`, Drawers & Setup) | `pages/DpiDashboard.jsx`, `pages/DpiActivityPage.jsx`, `components/DPI/{DpiCategoryChart,DpiSetupGuide,WebEvidenceDrawer}.jsx` | P0, P2, P3 | `--nv-*` theming, `Tabs` `count` badges, visibility polling fallback, `uplot` sync | `DpiSetupGuide` uses `--nv-*` tokens & relative/configurable paths (no `#374151` or `C:\Users\prem\...`); `Tabs` renders `count`; `DpiDashboard` updates `evidenceGroups` on poll/WS. |
| **F8** | Applications & Overrides (`/apps`, `/apps/:appName`) | `pages/ApplicationsPage.jsx`, `pages/ApplicationDevicesPage.jsx`, `utils/apps.js` | P0, P1, P3 | `useVisibilityPolling` + React Query, `VirtualizedDataTable` | `ApplicationDevicesPage` stops background-tab polling (`useVisibilityPolling`); overrides `GlassModal` shows `sonner` toast confirmation. |
| **F9** | Threats & VPN Risk Triage (`/threats`, `/vpn`, `ThreatDrawer`) | `pages/ThreatsPage.jsx`, `pages/VPNPage.jsx`, `components/V2/ThreatDrawer.jsx`, `utils/intelTranslator.js` | P0, P1, P2 | `normalizeAlertEvent`, `--nv-*` tokens, `VirtualizedDataTable`, `+`/`-` NVQL pivots | Both WS `alert_event` (`time`/`score`/`src_ip`) and REST `/alerts/` (`timestamp`/`risk_score`/`device_ip`) render accurately; `ThreatDrawer` readable in `whiteboard-sketch`; search/severity/pause filters work. |
| **F10** | Live Activity Stream (`/activity`, `EvidenceDrawer`) | `pages/ActivityPage.jsx`, `components/V2/EvidenceDrawer.jsx`, `components/V2/TelemetryConfidence.jsx` | P0, P1, P2 | `useTelemetryStreamStore` ring buffer + `rAF` flush, `@tanstack/react-virtual`, `react-resizable-panels` | Single-packet spike bug removed; Live/Pause (`+N queued`) freezes scroll; `EvidenceDrawer` drops `#fff` and supports `+`/`-` NVQL pivots. |
| **F11** | Flow Logs, NVQL & Packet Inspector (`/logs`, `VirtualizedPacketInspector`) | `pages/LogsPage.jsx`, `components/PacketInspector/VirtualizedPacketInspector.jsx`, `utils/nvql.js` | P0, P1, P2 | Tokenized NVQL bar + `NVQL_FIELDS`, `react-resizable-panels@4.24.3`, `@tanstack/react-table` + `virtual` | ESLint passes; `VirtualizedPacketInspector` mounted in resizable split pane on `/logs` & `/activity`, styled via `--nv-*`, with `+`/`-` hover pivots updating `?nvql=`. |
| **F12** | Agent Fleet & Enrollment Monitoring (`/agents`, `/agents/:agentId`) | `pages/AgentMonitoringPage.jsx`, `pages/AgentDetailsPage.jsx` | P0, P3, P4 | `GlassModal` review form, Uptime-Kuma heartbeat ticks, `gateways_summary`, `uplot` detail chart | `window.prompt()` replaced by validated `GlassModal` (`review_reason` min length 1); heartbeat tick strip rendered per agent; `gateways_summary` surfaced in Fleet UI. |
| **F13** | Immersion Themes, Theme Store & Admin Settings (`/settings/appearance`, `/settings`) | `pages/ThemeStorePage.jsx`, `pages/SettingsPage.jsx`, `config/themes.js`, `immersion/**`, `utils/sound.js` | P0, P1, P4 | `@theme inline` `--nv-*` bridge, `setThreatLevel` wiring, `/admin/certificates*`, `/admin/audit/*`, `/health/workers` | All 9 themes (including `whiteboard-sketch`) apply seamlessly to new Radix/Tailwind/chart surfaces; `SettingsPage` surfaces worker health, mTLS cert revocation, and SHA-256 audit verification. |
| **F14** | V2 Shared UI Component Library & Skeletons | `components/V2/{DataTable,EmptyState,ErrorState,FilterBar,GlassModal,InsightList,MetricCard,PageHeader,SectionCard,SidePanel,StatusBadge,Switch,Tabs,TimelineRow}.jsx`, `components/UI/Skeletons.jsx` | P0, P1, P2 | `Tabs` `count` prop, `GlassModal` focus trap + `aria-describedby`, semantic `DataTable` + `sonner` | Zero invalid `<tr role="button">` interactions; modals/drawers trap focus and return focus on close; all V2 components honor `--nv-*` and `focus-visible`. |
| **F15** | Services, Realtime Socket.IO, Polling & Utilities | `services/api.js`, `socket.js`, `hooks/{useWebSocket,useVisibilityPolling}.js`, `config/runtime.js`, `utils/{exportUtils,presentation,roles,telemetry,time,webEvidence,webNoise}.js` | P0, P1, P4 | `!socket.active` guard, `normalizeFlowEvent`/`normalizeAlertEvent`, ring buffer, proactive `/auth/refresh` | Zero duplicate `socket.connect()` handshakes; 100% REST/WS payload normalization; `useVisibilityPolling` adopted universally. |
| **F16** | Styling System, Tooling & Automated Tests | `index.css`, `styles/*.css`, `package.json`, `vite.config.js`, `eslint.config.js`, `index.html`, `src/**/*.test.*` | P0, P1, P3, P4 | `@layer base` reset, `eslint-plugin-boundaries`, Rollup chunking, Vitest + headless browser checks | `npm run lint` exits `0`; `npm test` (existing 70+ tests + new coverage) exits `0`; `npm run build` succeeds with split async chunks. |

---

### 3.3 Backend API & Realtime Compatibility Matrix

#### 1. Zero-Breaking-Change Preservation Guarantee
- **Cookie JWT + CSRF Transport (`backend/core/dependencies.py`, `backend/middleware/csrf_protection.py`, `src/services/api.js:6-24`):** All requests continue sending `httpOnly` access cookies (`withCredentials: true`) and mirroring `XSRF-TOKEN` into `X-XSRF-TOKEN` on mutating requests.
- **Preserved Active Endpoints (`/api/v1/*`):** `auth/{login,register,logout,me}`, `health/status`, `devices/`, `alerts/{,ranking}`, `dashboard/{overview,activity,traffic-history,device-stats}`, `web/{activity,activity/groups,devices/{ip}/activity,devices/{ip}/activity/groups,devices/{ip}/status,policies/{agentId}}`, `apps/{summary,overrides,overrides/{domain},{appName}/devices,{appName}/workspace}`, `dpi/{status,apps/{appName}}`, `analytics/{overview,export}`, `logs/{flows,stats}`, `system/{admin-stats,status,logs,settings/maintenance,settings/monitoring,actions/scan,reset-data}`, `agents/{,{agentId},enrollment-requests,{id}/approve,{id}/reject,{agentId}/revoke}`.
- **Preserved Socket.IO Events (`backend/realtime.py`, `src/socket.js`):** Handshake cookie auth (`org:<id>` / `authenticated`) and all 5 server-emitted event names (`packet_event`, `alert_event`, `dashboard_update` at 500ms cadence, `device_event`, `dpi_event`) remain unchanged.

#### 2. Client-Side REST vs. WS Schema Normalization Contract (`src/utils/telemetry.js`)

| Domain | REST Payload Fields | Socket.IO Payload Fields | Client Normalizer Output (`normalizeFlowEvent` / `normalizeAlertEvent`) |
|---|---|---|---|
| **Alerts** (`/alerts/` vs `alert_event` & `dashboard_update.recent_alerts`) | `timestamp`, `risk_score`, `device_ip`, `alert_type`, `breakdown`, `resolved` | `time`, `score`, `src_ip`, `application`, `confidence_level` | `{ id, timestamp: a.timestamp ?? a.time, device_ip: a.device_ip ?? a.src_ip, risk_score: a.risk_score ?? a.score ?? 0, severity, message, application, alert_type, resolved: Boolean(a.resolved) }` |
| **Flows / Packets** (`/logs/flows`, `/dashboard/activity` vs `packet_event`) | `/logs/flows`: `last_seen`, `start_time`, `host`, `byte_count`, `src_port`, `dst_port`; `/dashboard/activity`: `timestamp`, `time`, `byte_count`, `size` (string) | `time_str`, `src_ip`, `dst_ip`, `domain`, `application`, `protocol`, `size` (bytes or str), `severity`, `risk_score`, `management_mode`, `network_scope`, `flow_direction`, `analysis_source`, `analysis_confidence` | `{ id, timestamp: f.timestamp ?? f.last_seen ?? f.time ?? f.time_str, src_ip, dst_ip, src_port, dst_port, domain: f.domain ?? f.host, application, protocol, byte_count: Number(f.byte_count ?? f.bytes ?? f.size ?? 0), risk_score, severity, management_mode, network_scope, flow_direction, analysis_source, analysis_confidence }` |
| **Overview Stats** (`dashboard/overview`, `dashboard/bundle`, `dashboard_update`) | `active_devices`, `total_devices`, `high_risk`, `flows_24h`, `bandwidth_bytes_sec`, `gateways_summary`, `fleet_summary` | Same (`live_telemetry_store.get_overview_stats`) | Always read `stats.high_risk ?? 0` and `item.byte_count ?? 0` in `traffic_history`. |

#### 3. Gateway Endpoint Verification Note
- **`GET /api/v1/gateway/` does NOT exist** in `backend/api/gateway.py` (which exposes only gateway-authenticated `POST` ingestion routes: `/register`, `/heartbeat`, `/devices/batch`, `/flows/batch`, `/rotate-credential`).
- Gateway sensor status (`gateways_summary: {online, offline, total, degraded, queue_depth}`) and fleet queue depth (`fleet_summary: {total_queue_depth, total_degraded}`) are already delivered inside `GET /api/v1/dashboard/overview`, `GET /api/v1/dashboard/bundle`, and the 500ms `dashboard_update` Socket.IO event (`live_telemetry_store.py:336-390`).

#### 4. Safe Optional Adoption Guide for Unused Backend Endpoints

| Backend Endpoint | Auth Requirement | Verified Response Shape | Frontend Integration & Critical Caveats |
|---|---|---|---|
| `POST /api/v1/auth/refresh` (`auth.py:302-371`) | `httpOnly` refresh cookie + `XSRF-TOKEN` (`POST`) | `{"status": "success", "message": "Session refreshed"}` + rotated cookies | **Critical `XSRF-TOKEN` Caveat (`auth.py:114`):** `XSRF-TOKEN` shares the 30-minute `ACCESS_TOKEN_MINUTES` `max_age`. Schedule a proactive refresh timer at **~25 minutes** (before cookie expiry) so `CSRFProtectionMiddleware` does not return `403` on expired `XSRF-TOKEN`. Fallback to `'netvisor:auth-expired'` on error. |
| `GET /api/v1/dashboard/bundle` (`dashboard.py:80-109`) | `require_org_admin` | `{ overview, activity, alerts, devices[:10], apps[:10], traffic_history }` | Consolidates `DashboardPage.jsx:66-72`'s 5 parallel REST calls into a single 3s-cached query; retain individual endpoints for sub-page filters (`traffic-history?resolution=second`). |
| `GET /api/v1/devices/{device_id}/risk` (`devices.py:28-38`) | `require_org_admin` | `{ device_id, organization_id, current_score, risk_level, reasons }` | Fetch lazily on `UserPage` Overview tab and `ThreatDrawer` to display explainable risk factors. |
| `GET /api/v1/health/workers` (`health.py:161-171`) & `/health/ready` (`health.py:60-107`) | **Public** | `workers`: `{ status, workers, total_workers, healthy_workers }`; `ready`: `{ status, checks, advisories, release }` | Poll in Header 3-Tier Health Pill and `SettingsPage` System Health panel; handle `503` `detail` payload gracefully in `/health/ready`. |
| `GET /api/v1/admin/certificates*` & `POST .../revoke` (`certificates.py:33-258`) | `require_org_scoped_role("org_admin", "super_admin")` | `{ certificates }`, `{ ca_cert_pem, ca_fingerprint }`, `{ revocations }`, `{ status: "revoked" }` | Add admin-gated mTLS Certificate Lifecycle panel in `SettingsPage` / `AgentMonitoringPage` with `GlassModal` revocation confirmation (`serial_number`, `reason`). |
| `GET /api/v1/admin/audit/{verify,tip,logs}` (`audit_integrity.py:8-82`) | `require_org_admin` | `verify`: `{ status: "ok"\|"partial"\|"broken", total_checked, first_broken_id, chain_tip }`; `logs`: `{ total, limit, offset, logs }` | Add admin-gated Tamper-Evident Audit Trail panel in `SettingsPage` with live hash-chain verification trigger and paginated log table. |

---

### 3.4 M2 Interactive PoC Prototype Specifications (`/poc`)

#### Architecture, Isolation & Theme Compliance Rules
1. **Routing & `Sidebar.test.jsx` Protection:**
   - Mount `/poc` inside `<ProtectedRoute />` -> `<MainLayout />` in `frontend/src/App.jsx` via `const PocLabPage = lazy(() => import('./pages/PocLabPage.jsx'));`.
   - Add `{ match: (path) => path === '/poc', title: 'UI Upgrade Lab', subtitle: 'Interactive M2 architecture prototypes' }` to `Header.jsx:12-25` (`routeMeta`), plus a non-intrusive quick-launch trigger in `Header.jsx` (and `Cmd+K` palette inside `/poc`).
   - **Do NOT alter `Sidebar.jsx` navigation labels or `Sidebar.test.jsx`**, preserving all 11 asserted sidebar labels (`Dashboard`, `Devices`, `Applications`, `Fleet`, `Web Inspection`, `Threats`, `Traffic`, `Logs`, `VPN`, `Appearance`, `Settings`) so `Sidebar.test.jsx` passes unmodified.
2. **Component & Page Isolation:**
   - All PoC modules live under `frontend/src/pages/PocLabPage.jsx` and `frontend/src/components/POC/*` with dedicated Vitest/Testing Library specs (`PocLabPage.test.jsx`).
   - **Zero edits** to existing feature pages (`DashboardPage`, `ActivityPage`, `LogsPage`, `DevicesPage`, `ThreatsPage`, etc.) during M2; only minimal Phase 0 ESLint fix (`VirtualizedPacketInspector.jsx:1` & `.test.jsx:1` unused `React` imports) plus `App.jsx`/`Header.jsx` wiring are permitted so `npm run lint`, `npm test`, and `npm run build` all pass cleanly.
3. **Full `ImmersionProvider` Theme Compatibility:**
   - Every PoC component styles strictly via `--nv-*` CSS variables (`--nv-bg`, `--nv-surface`, `--nv-surface-soft`, `--nv-surface-strong`, `--nv-border`, `--nv-text`, `--nv-text-soft`, `--nv-text-muted`, `--nv-accent`, `--nv-success`, `--nv-warning`, `--nv-danger`) and `useImmersion()` (`palette`, `animationsEnabled`, `activeTheme`), rendering crisply across `core`, `cyberpunk-tokyo`, and `whiteboard-sketch`.
4. **Shared `usePocTelemetryStream` Data Adapter:**
   - **Deterministic Synthetic Stream (Default):** Generates repeatable flows across subnets (`10.0.1.0/24` Corporate, `10.0.2.0/24` Core Servers, `172.16.0.0/24` DMZ / VPN) into a `useRef` ring buffer (`2,000` max packets) flushed on `requestAnimationFrame` / 150ms cadence for deterministic automated/headless testing without backend dependency.
   - **Live Backend Adapter (Optional Mode Toggle):** Switches seamlessly to `useWebSocket('packet_event', ...)` + `systemService.getFlowLogs({ limit: 100 })` + `systemService.getDevices()` normalized via `normalizeFlowEvent()`.

#### PoC 1 — Tokenized NVQL Query Bar & `Cmd/Ctrl+K` Command Palette (`PocNvqlCommandBar.jsx`)
- **UI Layout:** Top query bar with NVQL input, live syntax status indicator (`NVQL.validate` from `utils/nvql.js`), field/operator autocomplete dropdown (`ip.src`, `ip.dst`, `ip.addr`, `tcp.port`, `frame.protocols`, `dns.qry.name`, `tls.handshake.sni`, `threat.detected`, `frame.len`), and horizontal wrap tray of removable/invertible (`+ Include` / `- Exclude`) filter chips. Modal `Cmd/Ctrl+K` Command Palette (`role="dialog"`, `aria-modal="true"`) grouped by `NVQL Filter Presets`, `Workspace Routes`, `Theme Switcher` (`changeTheme`), and `Stream Controls`.
- **User Interactions:** Typing a valid NVQL clause and pressing `Enter` creates a tokenized chip and compiles the predicate via `NVQL.compile`; clicking a chip's `+`/`-` toggle inverts the clause (`!(...)`); clicking `×` removes it; pressing `Cmd/Ctrl+K` (or clicking the palette trigger) opens keyboard-navigable (`ArrowUp`/`ArrowDown`/`Enter`/`Escape`) command actions.
- **State / Data Flow & URL Sync:** Active NVQL string and chips sync bidirectionally with URL search params (`?nvql=...`) via `useSearchParams()` and filter PoC 2's virtualized flow buffer and PoC 3's highlighted topology paths.
- **Keyboard & A11y:** Full `combobox`/`listbox` `aria-activedescendant` autocomplete navigation, `Escape` dismissal returning focus to trigger, and `focus-visible` outlines.
- **Acceptance Checks:** Invalid NVQL syntax displays inline validation feedback without crashing; Enter adds a removable/invertible chip updating `?nvql=` and filtering PoC 2 rows; `Cmd+K` opens, filters commands, switches theme/route/pause state, and closes on `Escape`.

#### PoC 2 — Buffered Virtualized Flow Stream & Resizable `PacketInspector` Split Pane (`PocFlowWorkspace.jsx`)
- **UI Layout:** Left pane displays a fixed-height (`32px` row height) virtualized flow table (`Timestamp`, `Src IP:Port`, `Dst IP:Port`, `Proto`, `App/SNI`, `Bytes`, `Verdict/Risk` in `tabular-nums font-mono`) with stream toolbar (`Live` / `Pause` button + `+N queued` badge + `Burst +250` test trigger). Right pane (split via draggable `role="separator"` divider, collapsing below `768px` into an overlay drawer) renders a `--nv-*`-themed `PacketInspector` with `Summary`, `Headers`, and `Hex` tabs.
- **User Interactions:** Clicking `Pause` freezes visible rows while `useRef` ring buffer continues accumulating incoming frames (`+N queued` increments); clicking `Resume` flushes queued packets into view. Dragging the divider (or pressing `ArrowLeft`/`ArrowRight` on the `role="separator"` handle) resizes the split ratio (`30%–75%`). Clicking any flow row opens its `Summary`/`Headers`/`Hex` inspection; hovering any `src_ip`, `dst_ip`, `dst_port`, `protocol`, or `tls_sni` value reveals `+` Include / `-` Exclude pivot buttons that append/negate NVQL chips in PoC 1.
- **State / Data Flow:** `useRef` ring buffer caps at `2,000` flows (`rAF`/150ms flush), keeping DOM row count constant (~15–25 visible rows) even at 2,000+ buffered items.
- **Keyboard & A11y:** Arrow-key resizable `role="separator"` (`aria-valuemin`, `aria-valuemax`, `aria-valuenow`), `tablist`/`tab` switching across `Summary`/`Headers`/`Hex`, keyboard-focusable flow rows and `+`/`-` pivot buttons.
- **Acceptance Checks:** `Burst +250` while paused increments `+N queued` without shifting scroll position; `Resume` merges queued rows; dragging or arrow-keying separator updates pane width; clicking `+` pivot on a row's IP filters the table immediately.

#### PoC 3 — 2D Interactive Subnet & Threat Topology Map (`PocTopologyMap.jsx`)
- **UI Layout:** Interactive pan/zoom canvas with toolbar (`Reset View`, `Zoom +/-`, `Animate Edges` toggle, `Clear Node Filter`) grouping device nodes inside 3 subnet zone containers (`10.0.1.0/24 Corporate`, `10.0.2.0/24 Core Servers`, `172.16.0.0/24 DMZ / VPN`), connected by directional traffic edges colored by verdict (`allowed` -> `--nv-success`, `elevated` -> `--nv-warning`, `blocked/threat` -> `--nv-danger`), plus a compact corner minimap/legend.
- **User Interactions:** Pointer drag pans the canvas; zoom buttons/wheel scale smoothly (`transform: translate3d(...) scale(...)`); clicking a device node highlights its connected edges and injects `ip.addr == <device.ip>` into PoC 1's NVQL bar (and highlights matching flows in PoC 2); clicking the active node again (or `Clear Node Filter`) removes the filter.
- **State / Data Flow:** Node risk badges, packet-per-second counters, and edge colors update dynamically from `usePocTelemetryStream`'s active flow window, and honor `animationsEnabled` / reduced-motion preferences.
- **Keyboard & A11y:** Device nodes are keyboard-focusable `<button>` elements with `aria-pressed` selection state and descriptive `aria-label` (`hostname, ip, status`).
- **Acceptance Checks:** Clicking a subnet node populates `ip.addr == ...` in PoC 1 and filters PoC 2 to flows involving that host; zoom/pan and edge animation toggles operate with zero console errors.

#### PoC 4 — Crosshair-Synchronized Telemetry Strip & Blameless 3-Tier Connection Health Pill (`PocTelemetryStrip.jsx`, `PocHealthPill.jsx`)
- **UI Layout:**
  - **Telemetry Strip:** 3 stacked time-series charts (`Throughput Mbps`, `Packet Drops`, `High-Risk Flows`) with shaded anomaly windows and a shared vertical crosshair scrubber + declarative React tooltip.
  - **Blameless 3-Tier Health Pill:**
    - *Tier 1 (Surface Pill):* Compact status pill (`Live · 18ms` / `Degraded · Polling` / `Error · Offline`) + mini Uptime-Kuma-style discrete heartbeat tick strip.
    - *Tier 2 (Structured Popover):* Displays Socket.IO room subscriptions (`org:demo`, `authenticated`), ring-buffer utilization (`N / 2000`), dropped-frame count, and recent 20-tick heartbeat bar.
    - *Tier 3 (Blameless 4-Part Recovery Card):* Expandable diagnostic drawer triggered automatically on simulated/real disconnect showing: (1) **What happened**, (2) **Why**, (3) **Actionable Controls** (`[Retry Sync]`, `[Switch to Polling]`, plus demo triggers `[Simulate Degraded]` / `[Simulate Disconnect]`), and (4) **Copyable Trace ID**.
- **User Interactions:** Hovering any of the 3 stacked charts scrubs the vertical crosshair and exact bucket readout across all 3 charts simultaneously; clicking the Tier 1 Health Pill opens Tier 2 breakdown; triggering `Simulate Disconnect` transitions the pill to Tier 3 Blameless Recovery where clicking `[Retry Sync]` restores `Live` state.
- **Motion & A11y:** Animated inside `<LazyMotion features={domAnimation}>` using `<m.div>` composite-only transforms (`opacity`, `transform`) and `useReducedMotion()`, plus `aria-expanded` / `aria-live="polite"` status announcements.
- **Acceptance Checks:** Crosshair hover synchronizes across all 3 charts; clicking Health Pill opens Tier 2 metrics; simulating disconnect reveals all 4 Blameless Recovery parts and `[Retry Sync]` recovers cleanly.

---

## Recommended Execution Order

1. **Phase 0** — Lint, `@layer base` + `@theme inline`, REST/WS field & bug fixes (unblocks CI and eliminates theme/data defects).
2. **Phase 1** — `QueryProvider`, `useTelemetryStreamStore` ring buffer, `LazyMotion`, and V2/Sonner foundation.
3. **M2 `/poc` Lab** — Implement and verify PoCs 1–4 in `frontend/src/pages/PocLabPage.jsx` + `src/components/POC/*` to validate patterns interactively before wide rollout.
4. **Phase 2** — Production rollout of Virtualized `DataTable`, `Cmd+K` Command Palette, Tokenized NVQL Bar, and `VirtualizedPacketInspector` split panes into `/logs`, `/activity`, `/threats`, `/devices`.
5. **Phase 3** — Production rollout of `@xyflow/react` + `elkjs` topology, `uplot` cursor-synced charts, and Tailscale/Uptime-Kuma fleet rows.
6. **Phase 4** — Proactive `POST /auth/refresh`, RBAC parity, unused admin/bundle hooks (`dashboard/bundle`, `admin/certificates*`, `admin/audit/*`, `health/workers`), `eslint-plugin-boundaries`, and full Playwright theme verification.

---

## Definition of Done for Every Phase

- [ ] Target features and migrations implemented cleanly without verbatim external code copying.
- [ ] `npm run lint` (`eslint .`) exits `0` with zero errors.
- [ ] `npm test` (`vitest run`) passes all existing and newly added behavioral tests.
- [ ] `npm run build` (`vite build`) completes cleanly with no chunking or CSS cascade regressions.
- [ ] Interactive verification confirms zero console/runtime errors across `core`, `cyberpunk-tokyo`, and `whiteboard-sketch` Immersion themes.
- [ ] 100% compatibility preserved with NetVisor `backend/` `/api/v1/*` REST contracts and Socket.IO realtime events.
