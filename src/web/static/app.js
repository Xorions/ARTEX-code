"use strict";

const $ = (id) => document.getElementById(id);
const providerNames = ["openrouter", "openai", "anthropic", "google_genai", "ollama"];
const providerPresets = Object.freeze({
  openrouter: "https://openrouter.ai/api/v1",
  openai: "https://api.openai.com/v1",
  anthropic: "https://api.anthropic.com",
  google_genai: "https://generativelanguage.googleapis.com",
  ollama: "http://localhost:11434/v1",
});
const llmRoles = ["planner", "worker"];
const activeRunStates = new Set(["starting", "running", "stopping"]);
let latestMemory = { assets: [], actions: [], findings: [] };
let lastRunCompletion = null;
let controlsInitialized = false;
let targetInitialized = false;
let llmSavedMasks = { planner: "", worker: "" };

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function detailMessage(detail) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((item) => {
      const location = Array.isArray(item?.loc)
        ? item.loc.filter((part) => part !== "body" && part !== "query" && part !== "path").join(".")
        : "";
      const message = item?.msg || "Invalid value";
      return location ? `${location}: ${message}` : message;
    }).join("; ");
  }
  return "";
}

async function request(path, options = {}) {
  const { headers = {}, ...rest } = options;
  const response = await fetch(path, {
    ...rest,
    headers: { "Content-Type": "application/json", ...headers },
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(detailMessage(result.detail) || `Request failed (${response.status})`);
  }
  return result;
}

function logLine(message) {
  const feed = $("feed");
  feed.appendChild(element("div", "border-b border-zinc-900 py-1", message));
  feed.scrollTop = feed.scrollHeight;
}

function setRunIndicator(run) {
  const status = run?.status || "idle";
  const badge = $("run-indicator");
  badge.className = `flex items-center gap-2 rounded-full border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-300 status-${status}`;
  const dot = badge.querySelector(".status-dot");
  dot.classList.toggle("pulse-dot", activeRunStates.has(status));
  $("run-state").textContent = `Run: ${status}`;
  $("stop").disabled = !["starting", "running"].includes(status);
}

function fillProviderSelect(id, selected) {
  const select = $(id);
  select.replaceChildren();
  providerNames.forEach((name) => select.appendChild(element("option", "", name)));
  select.value = providerNames.includes(selected) ? selected : "openai";
}

async function refreshStatus() {
  try {
    const data = await request("/api/status");
    if (["completed", "failed"].includes(data.run?.status)) {
      const completion = `${data.run.run_id}:${data.run.status}`;
      if (completion !== lastRunCompletion) {
        refreshReports();
        refreshMemory();
        lastRunCompletion = completion;
      }
    }
    setRunIndicator(data.run);
    $("scope-indicator").textContent = data.configuration_valid
      ? "Scope valid" : `Scope invalid · ${data.configuration_error || "check scope.yaml"}`;
    $("kpi-network").textContent = `${data.docker.available ? "Docker online" : "Docker offline"} · ${data.network_profile || "unknown"}`;
    $("kpi-network").title = data.docker.error || data.docker.version || "";
    const targets = $("targets");
    targets.replaceChildren();
    (data.targets || []).forEach((target) => {
      const option = element("option");
      option.value = target.value;
      targets.appendChild(option);
    });
    if (!targetInitialized && data.targets?.length) {
      $("target").value = data.targets[0].value;
      targetInitialized = true;
    }
    if (!controlsInitialized) {
      $("network-profile").value = data.network_profile || "none";
      fillProviderSelect("planner-provider", data.models.planner_provider);
      fillProviderSelect("worker-provider", data.models.worker_provider);
      $("planner-model").value = data.models.planner_model || "";
      $("worker-model").value = data.models.worker_model || "";
      controlsInitialized = true;
    }
  } catch (error) {
    $("scope-indicator").textContent = `Status unavailable · ${error.message}`;
    logLine(`Status error: ${error.message}`);
  }
}

function appendTableRow(body, values, emptyText) {
  body.replaceChildren();
  if (!values.length) {
    const row = element("tr");
    const cell = element("td", "px-4 py-4 text-sm text-zinc-500", emptyText);
    cell.colSpan = body.parentElement.querySelectorAll("thead th").length;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  values.forEach((cells) => {
    const row = element("tr", "hover:bg-zinc-900/70");
    cells.forEach((cell) => {
      const td = element("td", "px-4 py-3 align-top text-sm text-zinc-300");
      td.appendChild(cell instanceof Node ? cell : element("span", "", cell ?? "—"));
      row.appendChild(td);
    });
    body.appendChild(row);
  });
}

function severityBadge(severity) {
  const value = String(severity || "info").toLowerCase();
  const known = ["critical", "high", "medium", "low", "info"].includes(value) ? value : "info";
  return element("span", `severity-${known} rounded-full px-2 py-1 text-xs font-medium uppercase`, known);
}

function renderAssets(data) {
  const rows = (data.assets || []).map((asset) => [asset.node_type, asset.value, asset.id]);
  appendTableRow($("asset-rows"), rows, "No assets recorded.");
}

function renderActions(data) {
  const rows = (data.actions || []).map((action) => [
    action.status,
    action.intent_id,
    action.id,
    action.error_signature || "—",
  ]);
  appendTableRow($("action-rows"), rows, "No actions recorded.");
}

function renderFindings(data) {
  const findings = data.findings || [];
  const body = $("finding-rows");
  body.replaceChildren();
  if (!findings.length) {
    appendTableRow(body, [], "No verified findings recorded.");
    return;
  }
  findings.forEach((finding) => {
    const row = element("tr", "cursor-pointer hover:bg-zinc-900/70");
    row.tabIndex = 0;
    [severityBadge(finding.severity), finding.finding_type, finding.status,
      finding.source_action_log_id || "Unavailable"].forEach((value) => {
      const cell = element("td", "px-4 py-3 align-top text-sm text-zinc-300");
      cell.appendChild(value instanceof Node ? value : element("span", "break-all", value));
      row.appendChild(cell);
    });
    const showDetails = () => {
      const detail = $("finding-detail");
      detail.replaceChildren();
      detail.appendChild(element("p", "font-medium text-zinc-200", finding.finding_type || "Finding details"));
      detail.appendChild(element("p", "mt-1 break-all", `source_action_log_id: ${finding.source_action_log_id || "not present in stored payload"}`));
      detail.appendChild(element("p", "mt-1", `Confidence: ${finding.confidence || "unknown"} · Verification: ${finding.verification_status || finding.status || "unknown"}`));
      if (finding.data?.evidence) detail.appendChild(element("pre", "mt-2 whitespace-pre-wrap break-words text-zinc-400", finding.data.evidence));
    };
    row.addEventListener("click", showDetails);
    row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") showDetails(); });
    body.appendChild(row);
  });
}

async function refreshMemory() {
  try {
    latestMemory = await request("/api/memory/summary");
    $("kpi-assets").textContent = latestMemory.asset_count ?? 0;
    $("kpi-actions").textContent = latestMemory.action_count ?? 0;
    $("kpi-findings").textContent = (latestMemory.findings || []).length;
    renderAssets(latestMemory);
    renderActions(latestMemory);
    renderFindings(latestMemory);
  } catch (error) {
    logLine(`Memory error: ${error.message}`);
  }
}

async function loadScope() {
  try {
    const result = await request("/api/config/scope");
    $("scope-editor").value = JSON.stringify(result.scope, null, 2);
    $("scope-message").textContent = result.validation.valid
      ? "Current scope passes guardrail validation."
      : `Current scope needs attention: ${result.validation.error}`;
    $("scope-message").className = `mt-3 text-sm ${result.validation.valid ? "text-zinc-400" : "text-amber-300"}`;
  } catch (error) {
    $("scope-message").textContent = error.message;
    $("scope-message").className = "mt-3 text-sm text-rose-300";
  }
}

async function saveScope() {
  try {
    const scope = JSON.parse($("scope-editor").value);
    const result = await request("/api/config/scope", { method: "PUT", body: JSON.stringify(scope) });
    $("scope-message").textContent = `Saved and validated · network profile: ${result.network_profile}`;
    $("scope-message").className = "mt-3 text-sm text-emerald-300";
    $("network-profile").value = result.network_profile || "none";
    targetInitialized = false;
    await refreshStatus();
  } catch (error) {
    $("scope-message").textContent = error instanceof SyntaxError ? "Scope editor must contain valid JSON." : error.message;
    $("scope-message").className = "mt-3 text-sm text-rose-300";
  }
}

function llmField(role, name) {
  return $(`llm-${role}-${name}`);
}

function updateBaseUrlPlaceholder(role) {
  const provider = llmField(role, "provider").value;
  llmField(role, "base-url").placeholder = providerPresets[provider] || "Provider default";
}

function updateApiKeyPlaceholder(role, masked, clearValue = false) {
  const input = llmField(role, "api-key");
  if (clearValue) input.value = "";
  if (masked) {
    input.placeholder = `${masked} (saved — leave blank to keep)`;
  } else if (llmField(role, "provider").value === "ollama") {
    input.placeholder = "Optional for Ollama";
  } else {
    input.placeholder = "Enter API key";
  }
}

function applyLlmConfig(config) {
  if (!config) return;
  llmRoles.forEach((role) => {
    const roleConfig = config[role] || {};
    const providerSelect = llmField(role, "provider");
    const provider = providerNames.includes(roleConfig.provider) ? roleConfig.provider : "openai";
    providerSelect.value = provider;
    llmField(role, "base-url").value = roleConfig.base_url || "";
    llmField(role, "model").value = roleConfig.model || "";
    llmSavedMasks[role] = roleConfig.api_key || "";
    updateApiKeyPlaceholder(role, llmSavedMasks[role], true);
    updateBaseUrlPlaceholder(role);
  });
  if (config.planner_max_tokens !== undefined && config.planner_max_tokens !== null) {
    $("planner-max-tokens").value = config.planner_max_tokens;
  }
  if (config.planner_timeout_seconds !== undefined && config.planner_timeout_seconds !== null) {
    $("planner-timeout-seconds").value = config.planner_timeout_seconds;
  }
}

async function loadLlmConfig() {
  const message = $("llm-save-message");
  try {
    const config = await request("/api/llm/config");
    applyLlmConfig(config);
    message.textContent = "";
    message.className = "min-h-5 text-sm text-zinc-400";
  } catch (error) {
    message.textContent = `Unable to load LLM settings: ${error.message}`;
    message.className = "min-h-5 text-sm text-rose-300";
  }
}

function readLlmRole(role) {
  return {
    provider: llmField(role, "provider").value,
    base_url: llmField(role, "base-url").value.trim(),
    model: llmField(role, "model").value.trim(),
    api_key: llmField(role, "api-key").value.trim(),
  };
}

function parseBoundedInteger(id, label, minimum, maximum) {
  const raw = $(id).value.trim();
  const value = Number(raw);
  if (!raw || !Number.isInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${label} must be an integer between ${minimum} and ${maximum}.`);
  }
  return value;
}

function toggleApiKeyVisibility(role) {
  const input = llmField(role, "api-key");
  const button = llmField(role, "key-toggle");
  const reveal = input.type === "password";
  input.type = reveal ? "text" : "password";
  button.textContent = reveal ? "Hide" : "Show";
  button.setAttribute("aria-label", reveal ? "Hide API key" : "Show API key");
  button.setAttribute("aria-pressed", String(reveal));
}

function renderLlmTestResult(role, result, transportError = null) {
  const box = llmField(role, "test-result");
  box.replaceChildren();
  box.classList.remove("hidden");
  if (!result) {
    box.className = "rounded-lg border px-3 py-2 text-xs border-rose-900 bg-rose-950/40 text-rose-100";
    box.appendChild(element("p", "font-medium", "Failed"));
    box.appendChild(element("p", "mt-1 whitespace-pre-wrap break-words", transportError || "Connection test failed."));
    return;
  }
  const ok = Boolean(result.ok);
  const latency = Number.isFinite(Number(result.latency_ms)) ? `${Math.round(Number(result.latency_ms))} ms` : "—";
  box.className = ok
    ? "rounded-lg border px-3 py-2 text-xs border-emerald-900 bg-emerald-950/30 text-emerald-100"
    : "rounded-lg border px-3 py-2 text-xs border-rose-900 bg-rose-950/40 text-rose-100";
  box.appendChild(element("p", "font-medium", ok ? `Connected · ${latency}` : `Failed · ${latency}`));
  if (ok) {
    box.appendChild(element("p", "mt-1 whitespace-pre-wrap break-words", `Response: ${result.response_preview || "(empty response)"}`));
    const usage = result.usage;
    if (usage && typeof usage === "object") {
      const parts = [];
      if (usage.input_tokens !== undefined) parts.push(`${usage.input_tokens} input`);
      if (usage.output_tokens !== undefined) parts.push(`${usage.output_tokens} output`);
      if (usage.total_tokens !== undefined) parts.push(`${usage.total_tokens} total`);
      box.appendChild(element("p", "mt-1 text-emerald-200/80", parts.length ? `Usage: ${parts.join(" · ")} tokens` : `Usage: ${JSON.stringify(usage)}`));
    }
  } else {
    box.appendChild(element("p", "mt-1 whitespace-pre-wrap break-words", result.error || "Connection failed."));
  }
}

async function testLlmConnection(role) {
  const button = llmField(role, "test");
  const box = llmField(role, "test-result");
  const payload = { role, ...readLlmRole(role) };
  button.disabled = true;
  button.textContent = "Testing…";
  box.className = "rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs text-zinc-300";
  box.classList.remove("hidden");
  box.textContent = `Testing ${role} connection…`;
  try {
    const result = await request("/api/llm/test", { method: "POST", body: JSON.stringify(payload) });
    renderLlmTestResult(role, result);
  } catch (error) {
    renderLlmTestResult(role, null, error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Test Connection";
  }
}

async function saveLlmSettings() {
  const button = $("llm-save");
  const message = $("llm-save-message");
  try {
    const payload = {
      planner: readLlmRole("planner"),
      worker: readLlmRole("worker"),
      planner_max_tokens: parseBoundedInteger("planner-max-tokens", "Max Tokens", 256, 32768),
      planner_timeout_seconds: parseBoundedInteger("planner-timeout-seconds", "Timeout Seconds", 5, 3600),
    };
    button.disabled = true;
    button.textContent = "Saving…";
    message.textContent = "Saving LLM settings…";
    message.className = "min-h-5 text-sm text-zinc-400";
    const result = await request("/api/llm/config", { method: "POST", body: JSON.stringify(payload) });
    applyLlmConfig(result);
    message.textContent = result.saved ? "Settings saved to .env." : "Settings saved.";
    message.className = "min-h-5 text-sm text-emerald-300";
    await refreshStatus();
  } catch (error) {
    message.textContent = `Save failed: ${error.message}`;
    message.className = "min-h-5 text-sm text-rose-300";
  } finally {
    button.disabled = false;
    button.textContent = "Save Settings";
  }
}

async function refreshReports() {
  try {
    const result = await request("/api/reports");
    const container = $("reports");
    container.replaceChildren();
    (result.reports || []).forEach((report) => {
      const row = element("div", "flex flex-wrap items-center justify-between gap-3 px-4 py-4");
      const info = element("div");
      info.appendChild(element("p", "text-sm font-medium text-zinc-200", report.filename));
      info.appendChild(element("p", "mt-1 text-xs text-zinc-500", `${report.location} · ${report.size_bytes} bytes`));
      const link = element("a", "rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800", "Download");
      link.href = `/api/reports/${encodeURIComponent(report.filename)}`;
      link.download = report.filename;
      row.append(info, link);
      container.appendChild(row);
    });
    if (!(result.reports || []).length) container.appendChild(element("p", "px-4 py-5 text-sm text-zinc-500", "No reports available."));
  } catch (error) {
    logLine(`Reports error: ${error.message}`);
  }
}

function switchTab(name) {
  document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.toggle("hidden", panel.id !== `tab-${name}`));
  document.querySelectorAll(".nav-item").forEach((button) => {
    if (button.dataset.tab === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  const active = document.querySelector(`.nav-item[data-tab="${name}"]`);
  $("page-title").textContent = active?.textContent.replace(/^\s*\d+\s*/, "").trim() || "Overview & Live Feed";
  if (name === "assets") refreshMemory();
  if (name === "scope") loadScope();
  if (name === "reports") refreshReports();
  if (name === "llm") loadLlmConfig();
}

function connectLogs() {
  const protocol = location.protocol === "https:" ? "wss" : "ws";
  const socket = new WebSocket(`${protocol}://${location.host}/ws/logs`);
  socket.onmessage = (event) => {
    try {
      const item = JSON.parse(event.data);
      if (item.message) logLine(item.message);
    } catch (_) { logLine("Received an invalid log event."); }
  };
  socket.onclose = () => window.setTimeout(connectLogs, 1800);
  socket.onerror = () => socket.close();
}

document.querySelectorAll(".nav-item").forEach((button) => button.addEventListener("click", () => switchTab(button.dataset.tab)));
$("brand-logo").addEventListener("error", () => {
  $("brand-logo").classList.add("hidden");
  $("brand-fallback").classList.remove("hidden");
}, { once: true });
$("start").addEventListener("click", async () => {
  try {
    const result = await request("/api/runs/start", { method: "POST", body: JSON.stringify({
      dry_run: $("dry-run").checked,
      target: $("target").value || null,
      task: $("task").value.trim() || null,
      network_profile: $("network-profile").value,
      planner_provider: $("planner-provider").value,
      worker_provider: $("worker-provider").value,
      planner_model: $("planner-model").value || null,
      worker_model: $("worker-model").value || null,
    }) });
    logLine(`Run accepted: ${result.run_id}`);
    await refreshStatus();
  } catch (error) { logLine(`Start rejected: ${error.message}`); }
});
$("stop").addEventListener("click", async () => {
  try {
    const result = await request("/api/runs/stop", { method: "POST", body: "{}" });
    logLine(`Stop requested: ${result.run_id}`);
    await refreshStatus();
  } catch (error) { logLine(`Stop rejected: ${error.message}`); }
});
$("clear-feed").addEventListener("click", () => $("feed").replaceChildren());
$("load-scope").addEventListener("click", loadScope);
$("save-scope").addEventListener("click", saveScope);
$("refresh-reports").addEventListener("click", refreshReports);
$("llm-save").addEventListener("click", saveLlmSettings);
llmRoles.forEach((role) => {
  llmField(role, "provider").addEventListener("change", () => {
    const provider = llmField(role, "provider").value;
    llmField(role, "base-url").value = providerPresets[provider] || "";
    updateBaseUrlPlaceholder(role);
    updateApiKeyPlaceholder(role, llmSavedMasks[role]);
  });
  llmField(role, "key-toggle").addEventListener("click", () => toggleApiKeyVisibility(role));
  llmField(role, "test").addEventListener("click", () => testLlmConnection(role));
});
document.querySelectorAll(".refresh-memory").forEach((button) => button.addEventListener("click", refreshMemory));

refreshStatus();
refreshMemory();
refreshReports();
connectLogs();
window.setInterval(refreshStatus, 2500);
