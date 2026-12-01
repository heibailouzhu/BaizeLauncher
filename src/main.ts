// Baize Launcher 简化版 UI（Phase 5）：三视图（应用 / 代理档案 / 日志）+
// 应用配置页（顶部吸顶操作条，高级设置默认折叠）。
// 前端只通过 Tauri command 调后端，不直接碰文件系统与进程。
// 密码字段只在新建/编辑档案时经专用 command 写 Keychain，不进前端持久状态。

export {};

// Windows 上 .app 不存在，文案里的 .app 要换成 .exe（扫描目录、拖拽区、
// 手动添加占位、移除确认共 5 处）。WebView2 的 userAgent 含 "Windows"。
const IS_WINDOWS = navigator.userAgent.includes("Windows");

interface TauriCore {
  invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}
interface TauriEvent {
  listen: <T>(
    event: string,
    handler: (ev: { payload: T }) => void,
  ) => Promise<() => void>;
}
declare global {
  interface Window {
    __TAURI__?: { core: TauriCore; event: TauriEvent };
  }
}

function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const tauri = window.__TAURI__;
  if (!tauri) {
    return Promise.reject(new Error("window.__TAURI__ 不存在（检查 tauri.conf.json 的 withGlobalTauri）"));
  }
  return tauri.core.invoke<T>(cmd, args);
}

// ---------------- 类型（与 Rust DTO 同名同字段） ----------------

interface DbStatus {
  db_path: string;
  tables: string[];
  proxy_profile_count: number;
  app_count: number;
  log_count: number;
  wal_mode: string;
}
interface ScannedApp {
  bundle_id: string;
  display_name: string;
  app_path: string;
  executable_path: string;
  version: string | null;
  icon_cache_path: string | null;
  detected_framework: string;
  detection_evidence: string;
  already_added: boolean;
}
interface ScanReport {
  apps: ScannedApp[];
  dirs: string[];
  lnk_found: number;
  lnk_parsed: number;
}
interface AppDto {
  id: string;
  bundle_id: string;
  display_name: string;
  app_path: string;
  executable_path: string;
  version: string | null;
  detected_framework: string;
  detection_evidence: string | null;
  path_valid: boolean;
  proxy_profile_id: string | null;
  proxy_name: string | null;
  last_probe_status: string;
  running_status: string;
  running_label: string;
  already_added: boolean;
}
interface ProfileDto {
  id: string;
  name: string;
  scope: string;
  protocol: string;
  host: string;
  port: number;
  username: string | null;
  has_password: boolean;
  dns_via_proxy: boolean;
  no_proxy: string;
  ref_count: number;
  last_test_status: string;
  last_test_detail: string | null;
  last_test_at: string | null;
}
interface ConfigDto {
  app_id: string;
  proxy_profile_id: string | null;
  add_proxy_server: boolean;
  custom_env: Record<string, unknown>;
  custom_args: string[];
  last_probe_status: string;
  last_probe_at: string | null;
  last_probe_detail: string | null;
  preview_env: [string, string][];
  preview_args: string[];
  command_preview: string;
}
interface LaunchDto {
  status: string;
  pid: number | null;
  command_preview: string;
  message: string;
}
interface ProbeDto {
  status: string;
  stage_a_tcp_ok: boolean;
  stage_a_connect: boolean | null;
  stage_b_ok: boolean;
  detail: string;
}
interface LogDto {
  id: string;
  app_id: string | null;
  app_name: string | null;
  proxy_profile_id: string | null;
  action: string;
  channels_used: string;
  result: string;
  error_summary: string | null;
  duration_ms: number | null;
  created_at: string;
}
interface ConnectivityDto {
  reachable: boolean;
  connect_verified: boolean | null;
  detail: string;
}

// ---------------- 小工具 ----------------

const $ = <T extends HTMLElement>(id: string): T =>
  document.getElementById(id) as T;
const errorEl = $("error") as HTMLParagraphElement;

function showError(message: string): void {
  errorEl.hidden = false;
  errorEl.textContent = `出错：${message}`;
}
function clearError(): void {
  errorEl.hidden = true;
  errorEl.textContent = "";
}
// 弹窗内的报错：写在弹窗自己的 <p class="error"> 里（主区 #error 在
// 遮罩后面，弹窗开着时看不见）。弹窗外的操作继续用 showError。
function showModalError(id: string, message: string): void {
  const el = $(id) as HTMLParagraphElement;
  el.hidden = false;
  el.textContent = `出错：${message}`;
}
function clearModalError(id: string): void {
  const el = $(id) as HTMLParagraphElement;
  el.hidden = true;
  el.textContent = "";
}
function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function probeLabel(status: string): string {
  switch (status) {
    case "passed":
      return "测通通过";
    case "proxy_only":
      return "代理通、注入未确认";
    case "failed":
      return "测通失败";
    default:
      return "未验证";
  }
}

// ---------------- 首字母圆角方块图标（按名字哈希给稳定渐变） ----------------

const AVATAR_GRADIENTS = [
  "linear-gradient(135deg, #0a84ff, #5e5ce6)",
  "linear-gradient(135deg, #30a46c, #0a84ff)",
  "linear-gradient(135deg, #ff9f0a, #ff375f)",
  "linear-gradient(135deg, #bf5af2, #0a84ff)",
  "linear-gradient(135deg, #64d2ff, #0a84ff)",
  "linear-gradient(135deg, #ff375f, #bf5af2)",
];

function avatarGradient(name: string): string {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.codePointAt(0)!) >>> 0;
  return AVATAR_GRADIENTS[h % AVATAR_GRADIENTS.length];
}

function avatarLetter(name: string): string {
  const first = [...(name.trim() || "?")][0];
  return first.toUpperCase();
}

function appIconHtml(name: string): string {
  return `<span class="app-icon" style="background: ${avatarGradient(name)}">${esc(avatarLetter(name))}</span>`;
}

// ---------------- pill 徽标 ----------------

function probePill(status: string): string {
  const cls =
    status === "passed"
      ? "pill pill-green"
      : status === "failed"
        ? "pill pill-amber"
        : "pill";
  const dot =
    status === "passed"
      ? "dot-green"
      : status === "failed"
        ? "dot-red"
        : "dot-gray";
  return `<span class="${cls}"><span class="dot ${dot}"></span>${esc(probeLabel(status))}</span>`;
}

function runningPill(status: string, label: string): string {
  const running = status !== "not_running";
  return `<span class="pill"><span class="dot ${running ? "dot-green" : "dot-gray"}"></span>${esc(label)}</span>`;
}

function proxyPill(name: string | null): string {
  if (!name) return `<span class="pill">不使用代理</span>`;
  return `<span class="pill">${esc(name)}</span>`;
}

// ---------------- 状态 ----------------

let apps: AppDto[] = [];
let profiles: ProfileDto[] = [];
let logs: LogDto[] = [];
let currentAppId: string | null = null;
let currentConfig: ConfigDto | null = null;
let currentExePath = "";
let scanResults: ScanReport = { apps: [], dirs: [], lnk_found: 0, lnk_parsed: 0 };
let confirmAppId: string | null = null;
// 通用确认弹窗的用途：restart（应用运行中，退出并重新启动）/ remove（移除应用记录）。
let confirmMode: "restart" | "remove" | null = null;

// ---------------- 视图切换 ----------------

type View = "apps" | "profiles" | "logs" | "config";
function showView(view: View): void {
  for (const v of ["apps", "profiles", "logs", "config"] as View[]) {
    ($(`view-${v}`) as HTMLElement).hidden = v !== view;
  }
  for (const t of ["apps", "profiles", "logs"] as const) {
    // 配置页不是侧边栏菜单，归属应用管理：打开配置时仍高亮「应用管理」。
    $(`tab-${t}`).classList.toggle(
      "active",
      view === t || (view === "config" && t === "apps"),
    );
  }
  if (view === "apps") void refreshApps();
  if (view === "profiles") void refreshProfiles();
  if (view === "logs") void refreshLogs();
}
$("tab-apps").addEventListener("click", () => showView("apps"));
$("tab-profiles").addEventListener("click", () => showView("profiles"));
$("tab-logs").addEventListener("click", () => showView("logs"));

// ---------------- 边栏底部状态卡片 ----------------
// 数据来自已加载的列表（应用数、运行中的应用数、代理档案数），随列表刷新更新。

function renderSidebarStatus(): void {
  const running = apps.filter((a) => a.running_status !== "not_running").length;
  ($("sidebar-status-text") as HTMLElement).innerHTML =
    `<span class="status-line">运行应用：<b class="status-num">${running}</b> 个</span>` +
    `<span class="status-line">代理配置：<b class="status-num">${profiles.length}</b> 个</span>`;
}

// ---------------- 应用列表 ----------------

async function refreshApps(): Promise<void> {
  try {
    clearError();
    apps = await invoke<AppDto[]>("list_apps");
    renderApps();
    renderSidebarStatus();
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

function renderApps(): void {
  const q = ($("app-search") as HTMLInputElement).value.trim().toLowerCase();
  const list = $("app-list") as HTMLUListElement;
  const filtered = apps.filter(
    (a) =>
      !q ||
      a.display_name.toLowerCase().includes(q) ||
      a.bundle_id.toLowerCase().includes(q),
  );
  ($("app-empty") as HTMLParagraphElement).hidden = apps.length > 0;
  list.innerHTML = filtered
    .map(
      (a) => `<li class="app-row" data-id="${esc(a.id)}">
        ${appIconHtml(a.display_name)}
        <span class="app-main">
          <button type="button" class="app-name" data-act="config">${esc(a.display_name)}</button>
          <span class="muted small">${esc(a.bundle_id)}${a.path_valid ? "" : " · 路径失效"}</span>
          <span class="pill-row">${proxyPill(a.proxy_name)}${probePill(a.last_probe_status)}${runningPill(a.running_status, a.running_label)}</span>
        </span>
        ${
          a.running_status === "not_running"
            ? `<button type="button" class="primary big" data-act="launch">启动</button>`
            : `<span class="row"><button type="button" data-act="quit">退出</button><button type="button" class="primary big" data-act="launch">重启</button></span>`
        }
      </li>`,
    )
    .join("");
}

$("app-search").addEventListener("input", renderApps);
$("app-list").addEventListener("click", (ev) => {
  const target = ev.target as HTMLElement;
  const btn = target.closest("button") as HTMLButtonElement | null;
  const row = target.closest(".app-row") as HTMLElement | null;
  if (!btn || !row) return;
  const id = row.dataset.id as string;
  const act = btn.dataset.act as string;
  if (act === "config") void openConfig(id);
  else if (act === "launch") {
    const app = apps.find((a) => a.id === id);
    if (!app?.proxy_profile_id) {
      void openConfig(id);
      showError("请先选择一个代理档案");
    } else {
      void launchFlow(id, false);
    }
  } else if (act === "quit") void quitFlow(id);
});
$("add-app-btn").addEventListener("click", () => {
  ($("add-modal") as HTMLDivElement).hidden = false;
  void rescan();
});
$("add-close-btn").addEventListener("click", () => {
  ($("add-modal") as HTMLDivElement).hidden = true;
  void refreshApps();
});
$("rescan-btn").addEventListener("click", () => void rescan());
$("scan-search").addEventListener("input", renderScan);

async function rescan(): Promise<void> {
  try {
    clearModalError("add-error");
    scanResults = await invoke<ScanReport>("scan_apps", {});
    renderScan();
  } catch (err) {
    showModalError("add-error", err instanceof Error ? err.message : String(err));
  }
}

function renderScan(): void {
  const q = ($("scan-search") as HTMLInputElement).value.trim().toLowerCase();
  const list = $("scan-list") as HTMLUListElement;
  const filtered = scanResults.apps.filter(
    (a) =>
      !q ||
      a.display_name.toLowerCase().includes(q) ||
      a.bundle_id.toLowerCase().includes(q),
  );
  if (filtered.length === 0) {
    if (scanResults.apps.length === 0) {
      // 扫描到了 0 个应用：把统计打出来，空结果也能定位。
      const dirs = scanResults.dirs.map((d) => esc(d)).join("<br>");
      list.innerHTML = `<li class="scan-empty">没有扫描到应用（扫描了 ${scanResults.lnk_found} 个快捷方式，解析出 ${scanResults.lnk_parsed} 个目标）。<br>扫描目录：<br>${dirs || "（无）"}<br>可以把 .exe 直接拖进来，或在下方粘贴路径手动添加。</li>`;
    } else {
      list.innerHTML = `<li class="scan-empty">没有匹配的应用。</li>`;
    }
    return;
  }
  list.innerHTML = filtered
    .map(
      (a) => `<li class="scan-row">
        ${appIconHtml(a.display_name)}
        <span class="app-main">
          <strong>${esc(a.display_name)}</strong>
          <span class="muted small">${esc(a.bundle_id)}${a.version ? ` · v${esc(a.version)}` : ""}</span>
          <span class="muted small">推测为 ${esc(a.detected_framework)}（${esc(a.detection_evidence)}）</span>
        </span>
        <button type="button" data-path="${esc(a.app_path)}" ${a.already_added ? "disabled" : ""}>
          ${a.already_added ? "已添加" : "添加"}
        </button>
      </li>`,
    )
    .join("");
}

$("scan-list").addEventListener("click", async (ev) => {
  const btn = (ev.target as HTMLElement).closest("button") as HTMLButtonElement | null;
  if (!btn || btn.disabled) return;
  await addAppByPath(btn.dataset.path as string);
});
$("manual-add-btn").addEventListener("click", async () => {
  const path = ($("manual-path") as HTMLInputElement).value.trim();
  if (!path) {
    showModalError(
      "add-error",
      IS_WINDOWS ? "请先输入 .exe 或可执行文件路径" : "请先输入 .app 或可执行文件路径",
    );
    return;
  }
  await addAppByPath(path);
});

async function addAppByPath(path: string): Promise<void> {
  try {
    clearError();
    clearModalError("add-error");
    const app = await invoke<AppDto>("add_app", { appPath: path });
    ($("add-modal") as HTMLDivElement).hidden = true;
    await refreshApps();
    await openConfig(app.id);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    // 弹窗开着时报错写进弹窗里（#error 在遮罩后面看不见），失败不关弹窗；
    // 弹窗没开（主界面全局拖拽）时写主区的 #error。
    if (!($("add-modal") as HTMLDivElement).hidden) {
      showModalError("add-error", msg);
    } else {
      showError(msg);
    }
  }
}

// Tauri 拖拽事件（tauri://drag-drop，payload.paths 为拖入的路径）：
// 不可用时（非 Tauri 环境）不报错，手动输入框仍可添加。
async function setupDragDrop(): Promise<void> {
  const tauri = window.__TAURI__;
  if (!tauri?.event) return;
  try {
    await tauri.event.listen<{ paths: string[] }>("tauri://drag-drop", (ev) => {
      const first = ev.payload.paths?.[0];
      if (first) void addAppByPath(first);
    });
  } catch {
    // 拖拽事件不可用不是致命问题，忽略。
  }
}

// ---------------- 启动 / 退出 ----------------

async function launchFlow(appId: string, restartConfirmed: boolean): Promise<void> {
  try {
    clearError();
    const out = await invoke<LaunchDto>("launch_app", {
      appId,
      restartConfirmed,
    });
    if (out.status === "needs_confirm") {
      confirmAppId = appId;
      confirmMode = "restart";
      ($("confirm-title") as HTMLHeadingElement).textContent = "应用正在运行";
      ($("confirm-text") as HTMLParagraphElement).textContent = out.message;
      ($("confirm-ok-btn") as HTMLButtonElement).textContent = "退出并重新启动";
      ($("confirm-modal") as HTMLDivElement).hidden = false;
      return;
    }
    if (out.status === "open_preview_only") {
      showError(out.message + "\n" + out.command_preview);
      return;
    }
    await refreshApps();
    if (currentAppId === appId) await openConfig(appId);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
    await refreshApps();
  }
}
$("confirm-cancel-btn").addEventListener("click", () => {
  ($("confirm-modal") as HTMLDivElement).hidden = true;
  confirmAppId = null;
  confirmMode = null;
});
$("confirm-ok-btn").addEventListener("click", async () => {
  ($("confirm-modal") as HTMLDivElement).hidden = true;
  const mode = confirmMode;
  confirmMode = null;
  if (mode === "restart" && confirmAppId) {
    const id = confirmAppId;
    confirmAppId = null;
    await launchFlow(id, true);
  } else if (mode === "remove" && confirmAppId) {
    const id = confirmAppId;
    confirmAppId = null;
    try {
      clearError();
      await invoke("remove_app", { appId: id });
      if (currentAppId === id) currentAppId = null;
      showView("apps");
    } catch (err) {
      showError(err instanceof Error ? err.message : String(err));
    }
  }
});

async function quitFlow(appId: string): Promise<void> {
  try {
    clearError();
    await invoke<string>("quit_app", { appId });
    await refreshApps();
    if (currentAppId === appId) await openConfig(appId);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

// ---------------- 应用配置页 ----------------

// ---------------- 生效预览（实时） ----------------
// 勾选状态 / 所选档案 / 自定义参数任一变化，preview-args 与 command-preview
// 立即重算（不经过保存）：--proxy-server 由所选档案现场生成，规则与后端
// translator::translate 一致（socks5 档一律 socks5://）。

function effectiveArgs(): string[] {
  const out: string[] = [];
  const checked = ($("opt-proxy-server") as HTMLInputElement).checked;
  const selectedId = ($("config-profile") as HTMLSelectElement).value;
  const profile = profiles.find((p) => p.id === selectedId);
  if (checked && profile) {
    const scheme = profile.protocol === "socks5" ? "socks5" : profile.protocol;
    out.push(`--proxy-server=${scheme}://${profile.host}:${profile.port}`);
  }
  const custom = ($("custom-args") as HTMLTextAreaElement)
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  out.push(...custom);
  return out;
}

function shellQuote(s: string): string {
  // 与后端 launcher::command_preview 的 shell_quote 同规则。
  if (/^[A-Za-z0-9/._:=@-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function redactArg(a: string): string {
  // 与后端 redact_text 同口径：URL 里的 userinfo（密码）不显示。
  return a.replace(/:\/\/[^/\s]*@/g, "://");
}

function renderPreview(): void {
  if (!currentConfig) return;
  const args = effectiveArgs();
  ($("preview-args") as HTMLPreElement).textContent =
    "启动参数：\n" + (args.join(" ") || "（无）");
  const envPart = currentConfig.preview_env.map(([k, v]) => `${k}=${v}`).join(" ");
  const cmd = [
    envPart,
    shellQuote(currentExePath),
    ...args.map((a) => shellQuote(redactArg(a))),
  ]
    .filter(Boolean)
    .join(" ");
  ($("command-preview") as HTMLPreElement).textContent = cmd;
}

async function openConfig(appId: string): Promise<void> {
  try {
    clearError();
    currentAppId = appId;
    const app = await invoke<AppDto>("get_app", { appId });
    profiles = await invoke<ProfileDto[]>("list_profiles");
    currentConfig = await invoke<ConfigDto>("get_config", { appId });
    // 运行状态单独查一次 check_running（实时，不只用列表缓存）。
    const running = await invoke<{ status: string; label: string }>("check_running", { appId });
    ($("config-name") as HTMLElement).textContent = app.display_name;
    const configIcon = $("config-icon") as HTMLElement;
    configIcon.textContent = avatarLetter(app.display_name);
    configIcon.style.background = avatarGradient(app.display_name);
    const runningEl = $("config-running") as HTMLElement;
    runningEl.className = "pill";
    runningEl.innerHTML = `<span class="dot ${running.status !== "not_running" ? "dot-green" : "dot-gray"}"></span>${esc(running.label)}`;
    const launchBtn = $("launch-btn") as HTMLButtonElement;
    launchBtn.textContent = running.status === "not_running" ? "启动" : "重启";
    const select = $("config-profile") as HTMLSelectElement;
    select.innerHTML =
      `<option value="" disabled>请选择代理档案</option>` +
      profiles
        .map(
          (p) =>
            `<option value="${esc(p.id)}" ${currentConfig?.proxy_profile_id === p.id ? "selected" : ""}>${esc(p.name)}（${esc(p.protocol)}://${esc(p.host)}:${p.port}）</option>`,
        )
        .join("");
    ($("custom-env") as HTMLTextAreaElement).value = JSON.stringify(
      currentConfig.custom_env,
      null,
      2,
    );
    ($("custom-args") as HTMLTextAreaElement).value = currentConfig.custom_args.join("\n");
    ($("preview-env") as HTMLPreElement).textContent =
      "环境变量：\n" +
      currentConfig.preview_env.map(([k, v]) => `${k}=${v}`).join("\n");
    currentExePath = app.executable_path;
    ($("opt-proxy-server") as HTMLInputElement).checked =
      currentConfig.add_proxy_server ?? true;
    renderPreview();
    const probeEl = $("probe-result") as HTMLParagraphElement;
    if (currentConfig.last_probe_status !== "never") {
      probeEl.hidden = false;
      probeEl.textContent = `上次测通：${probeLabel(currentConfig.last_probe_status)}${currentConfig.last_probe_detail ? ` —— ${currentConfig.last_probe_detail}` : ""}`;
    } else {
      probeEl.hidden = true;
    }
    showView("config");
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

$("config-back").addEventListener("click", () => {
  currentAppId = null;
  showView("apps");
});
$("opt-proxy-server").addEventListener("change", renderPreview);
$("custom-args").addEventListener("input", renderPreview);
$("config-profile").addEventListener("change", renderPreview);
$("launch-btn").addEventListener("click", () => {
  if (!currentAppId) return;
  if (!currentConfig?.proxy_profile_id) {
    showError("请先选择一个代理档案");
    return;
  }
  void launchFlow(currentAppId, false);
});
$("probe-btn").addEventListener("click", async () => {
  if (!currentAppId) return;
  try {
    clearError();
    const btn = $("probe-btn") as HTMLButtonElement;
    btn.disabled = true;
    btn.textContent = "测试中……";
    const out = await invoke<ProbeDto>("probe_app", { appId: currentAppId });
    const probeEl = $("probe-result") as HTMLParagraphElement;
    probeEl.hidden = false;
    probeEl.textContent = `测通结果：${probeLabel(out.status)} —— ${out.detail}`;
    btn.disabled = false;
    btn.textContent = "测试代理";
    await openConfig(currentAppId);
  } catch (err) {
    const btn = $("probe-btn") as HTMLButtonElement;
    btn.disabled = false;
    btn.textContent = "测试代理";
    showError(err instanceof Error ? err.message : String(err));
  }
});
$("save-config-btn").addEventListener("click", async () => {
  if (!currentAppId || !currentConfig) return;
  try {
    clearError();
    const selectedProfile = ($("config-profile") as HTMLSelectElement).value;
    if (!selectedProfile) {
      showError("请先选择一个代理档案");
      return;
    }
    const customEnvRaw = ($("custom-env") as HTMLTextAreaElement).value.trim() || "{}";
    let customEnv: Record<string, unknown>;
    try {
      customEnv = JSON.parse(customEnvRaw) as Record<string, unknown>;
    } catch {
      showError("自定义环境变量不是合法 JSON 对象");
      return;
    }
    const customArgs = ($("custom-args") as HTMLTextAreaElement)
      .value.split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    currentConfig = await invoke<ConfigDto>("save_config", {
      appId: currentAppId,
      input: {
        proxy_profile_id: selectedProfile,
        add_proxy_server: ($("opt-proxy-server") as HTMLInputElement).checked,
        custom_env: customEnv,
        custom_args: customArgs,
      },
    });
    await openConfig(currentAppId);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
});
// 移除确认走应用内通用确认弹窗：window.confirm 在这个 Tauri 版本里
// 弹不出对话框（也不报错），点移除就卡在那一行、什么都不发生。
$("remove-app-btn").addEventListener("click", () => {
  if (!currentAppId) return;
  confirmAppId = currentAppId;
  confirmMode = "remove";
  ($("confirm-title") as HTMLHeadingElement).textContent = "移除应用";
  ($("confirm-text") as HTMLParagraphElement).textContent = IS_WINDOWS
    ? "确定移除这个应用吗？只删启动器的记录，不删 .exe 本身。"
    : "确定移除这个应用吗？只删启动器的记录，不删 .app 本身。";
  ($("confirm-ok-btn") as HTMLButtonElement).textContent = "移除";
  ($("confirm-modal") as HTMLDivElement).hidden = false;
});

// ---------------- 代理档案 ----------------

function profileTestLine(p: ProfileDto): string {
  if (p.last_test_status === "never") return "";
  const label = p.last_test_status === "passed" ? "通过" : "失败";
  return `<span class="muted small">上次测试：${label}${p.last_test_detail ? ` —— ${esc(p.last_test_detail)}` : ""}${p.last_test_at ? `（${esc(p.last_test_at)}）` : ""}</span>`;
}

async function refreshProfiles(): Promise<void> {
  try {
    clearError();
    profiles = await invoke<ProfileDto[]>("list_profiles");
    const list = $("profile-list") as HTMLUListElement;
    ($("profile-empty") as HTMLParagraphElement).hidden = profiles.length > 0;
    list.innerHTML = profiles
      .map(
        (p) => `<li class="profile-row" data-id="${esc(p.id)}">
          <span class="app-main">
            <strong>${esc(p.name)}</strong>
            <span class="muted small">${p.scope === "shared" ? "共享" : "专属"} · ${esc(p.protocol)}://${esc(p.host)}:${p.port}${p.username ? ` · 用户 ${esc(p.username)}` : ""}${p.has_password ? " · 已设密码" : ""}</span>
            <span class="muted small">被 ${p.ref_count} 个应用引用 · no_proxy: ${esc(p.no_proxy)}</span>
            ${profileTestLine(p)}
          </span>
          <span class="row">
            <button type="button" data-act="test">测试</button>
            <button type="button" data-act="edit">编辑</button>
            <button type="button" data-act="del">删除</button>
          </span>
        </li>`,
      )
      .join("");
    renderSidebarStatus();
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

$("profile-list").addEventListener("click", async (ev) => {
  const btn = (ev.target as HTMLElement).closest("button") as HTMLButtonElement | null;
  const row = (ev.target as HTMLElement).closest(".profile-row") as HTMLElement | null;
  if (!btn || !row) return;
  const id = row.dataset.id as string;
  const act = btn.dataset.act as string;
  if (act === "test") {
    // 测代理本身（TCP + 经代理真实发一次请求，socks5 做真握手）：
    // 结果由后端写回档案行，刷新列表后在行下方展示，不弹 alert。
    try {
      clearError();
      btn.disabled = true;
      btn.textContent = "测试中…";
      await invoke<ConnectivityDto>("test_profile", { id });
      await refreshProfiles();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "测试";
      showError(err instanceof Error ? err.message : String(err));
    }
  } else if (act === "edit") {
    const p = profiles.find((x) => x.id === id);
    if (!p) return;
    ($("pf-id") as HTMLInputElement).value = p.id;
    ($("profile-form-title") as HTMLElement).textContent = `编辑代理档案「${p.name}」`;
    ($("pf-name") as HTMLInputElement).value = p.name;
    ($("pf-scope") as HTMLSelectElement).value = p.scope;
    ($("pf-protocol") as HTMLSelectElement).value = p.protocol;
    ($("pf-host") as HTMLInputElement).value = p.host;
    ($("pf-port") as HTMLInputElement).value = String(p.port);
    ($("pf-username") as HTMLInputElement).value = p.username ?? "";
    ($("pf-password") as HTMLInputElement).value = "";
    ($("pf-no-proxy") as HTMLInputElement).value = p.no_proxy;
    ($("pf-dns") as HTMLInputElement).checked = p.dns_via_proxy;
    clearModalError("profile-error");
    ($("profile-modal") as HTMLDivElement).hidden = false;
  } else if (act === "del") {
    try {
      clearError();
      await invoke("delete_profile", { id });
      await refreshProfiles();
    } catch (err) {
      showError(err instanceof Error ? err.message : String(err));
    }
  }
});

$("profile-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    clearModalError("profile-error");
    const id = ($("pf-id") as HTMLInputElement).value;
    const port = Number(($("pf-port") as HTMLInputElement).value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      showModalError("profile-error", "端口必须是 1..65535 的整数");
      return;
    }
    // 密码语义：新建时留空 = 无密码；编辑时留空 = 不动；填了值 = 设置新密码。
    // 清空密码请把档案删了重建（有意不提供一键清空，避免误删）。
    const password = ($("pf-password") as HTMLInputElement).value;
    const input = {
      name: ($("pf-name") as HTMLInputElement).value.trim(),
      scope: ($("pf-scope") as HTMLSelectElement).value,
      protocol: ($("pf-protocol") as HTMLSelectElement).value,
      host: ($("pf-host") as HTMLInputElement).value.trim(),
      port,
      username: ($("pf-username") as HTMLInputElement).value.trim() || null,
      password: password === "" ? null : password,
      dns_via_proxy: ($("pf-dns") as HTMLInputElement).checked,
      no_proxy: ($("pf-no-proxy") as HTMLInputElement).value.trim(),
    };
    if (id) {
      await invoke("update_profile", { id, input });
    } else {
      await invoke("create_profile", { input });
    }
    resetProfileForm();
    ($("profile-modal") as HTMLDivElement).hidden = true;
    await refreshProfiles();
  } catch (err) {
    showModalError("profile-error", err instanceof Error ? err.message : String(err));
  }
});

$("add-profile-btn").addEventListener("click", () => {
  resetProfileForm();
  ($("profile-modal") as HTMLDivElement).hidden = false;
});
$("profile-close-btn").addEventListener("click", () => {
  ($("profile-modal") as HTMLDivElement).hidden = true;
});

function resetProfileForm(): void {
  clearModalError("profile-error");
  ($("pf-id") as HTMLInputElement).value = "";
  ($("profile-form-title") as HTMLElement).textContent = "新建代理档案";
  ($("profile-form") as HTMLFormElement).reset();
  ($("pf-no-proxy") as HTMLInputElement).value = "localhost,127.0.0.1,::1";
  ($("pf-dns") as HTMLInputElement).checked = true;
}
$("pf-reset").addEventListener("click", resetProfileForm);

// ---------------- 日志 ----------------

function logItem(l: LogDto): string {
  return `<li class="log-row">
    <span class="muted small">${esc(l.created_at)}</span>
    <strong>${esc(l.app_name ?? "—")}</strong>
    <span>${esc(l.action)}</span>
    <span>${l.result === "success" ? "成功" : l.result === "failed" ? "失败" : "已取消"}</span>
    <span class="muted small">${l.duration_ms !== null ? `${l.duration_ms}ms` : ""} ${esc(l.error_summary ?? "")}</span>
  </li>`;
}

async function refreshLogs(): Promise<void> {
  try {
    clearError();
    apps = await invoke<AppDto[]>("list_apps");
    const filter = $("log-filter") as HTMLSelectElement;
    const prev = filter.value;
    filter.innerHTML =
      `<option value="">全部应用</option>` +
      apps.map((a) => `<option value="${esc(a.id)}">${esc(a.display_name)}</option>`).join("");
    filter.value = prev;
    logs = await invoke<LogDto[]>("list_logs", { appId: prev || null });
    ($("log-list") as HTMLUListElement).innerHTML = logs.map((l) => logItem(l)).join("");
    ($("log-empty") as HTMLParagraphElement).hidden = logs.length > 0;
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}
$("log-filter").addEventListener("change", () => void refreshLogs());
$("prune-logs-btn").addEventListener("click", async () => {
  try {
    clearError();
    const n = await invoke<number>("prune_logs", {});
    alert(`已清理 ${n} 条过期日志（保留天数见 settings.log_retention_days，默认 90 天）`);
    await refreshLogs();
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
});

// ---------------- 启动 ----------------

async function checkBackend(): Promise<void> {
  const statusEl = $("backend-status") as HTMLSpanElement;
  try {
    await invoke<string>("ping", {});
    await invoke<DbStatus>("get_db_status", {});
    statusEl.className = "status-pill ok";
    statusEl.innerHTML = `<span class="dot dot-green"></span>已连接`;
  } catch (err) {
    statusEl.className = "status-pill bad";
    statusEl.innerHTML = `<span class="dot dot-red"></span>未连接`;
    void err;
  }
}

// Windows 文案：扫描目录、拖拽区、手动添加占位符三处静态文案。
if (IS_WINDOWS) {
  const hint = $("scan-hint");
  if (hint) hint.textContent = "扫描开始菜单（公共 + 当前用户，含子文件夹）。";
  const dz = $("drop-zone");
  if (dz) {
    dz.textContent =
      "把 .exe 拖到这里，或在下方粘贴/输入 .exe 或可执行文件路径后点「手动添加」";
  }
  const mp = $("manual-path") as HTMLInputElement | null;
  if (mp) mp.placeholder = "C:\\Program Files\\Cursor\\Cursor.exe 或 D:\\tools\\mytool.exe";
}

void setupDragDrop();
void checkBackend();
void refreshProfiles();
showView("apps");
