import { analyzeProbe } from "./analyzer.js";
import { enrichAnalysisWithAi, getAiAvailability } from "./ai.js";

const analyzeButton = document.getElementById("analyze-btn");
const exportJsonButton = document.getElementById("export-json-btn");
const exportMarkdownButton = document.getElementById("export-md-btn");
const statusText = document.getElementById("status-text");
const aiStatusText = document.getElementById("ai-status");
const useAiCheckbox = document.getElementById("use-ai");
const summaryEl = document.getElementById("summary");
const tabs = [...document.querySelectorAll(".tab")];
const panels = {
  overview: document.getElementById("panel-overview"),
  endpoints: document.getElementById("panel-endpoints"),
  watchlist: document.getElementById("panel-watchlist"),
  ambiguous: document.getElementById("panel-ambiguous"),
  xss: document.getElementById("panel-xss"),
  raw: document.getElementById("panel-raw")
};

const WATCHLIST_STORAGE_KEY = "watchlistItems";

let lastReport = null;
let lastAiSummary = null;
let watchlistItems = [];
let actionSerial = 0;
let actionPayloads = new Map();

boot();

async function boot() {
  bindTabs();
  bindControls();
  analyzeButton.addEventListener("click", runAnalysis);
  watchlistItems = await loadWatchlist();
  await refreshAiStatus();
  renderEmptyState();
}

function bindControls() {
  exportJsonButton.addEventListener("click", () => exportCurrentReport("json"));
  exportMarkdownButton.addEventListener("click", () => exportCurrentReport("markdown"));
  document.addEventListener("click", handleActionClick);
}

async function refreshAiStatus() {
  const availability = await getAiAvailability();
  aiStatusText.textContent = availability.status;
}

async function runAnalysis() {
  setBusy(true, "Collecting signals from the active tab…");
  summaryEl.classList.add("hidden");
  summaryEl.innerHTML = "";
  lastAiSummary = null;

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url) {
      throw new Error("No active tab was found.");
    }

    const probe = await collectProbe(tab);
    setBusy(true, "Analyzing endpoints, requests, and XSS signals…");

    lastReport = analyzeProbe(probe);

    if (useAiCheckbox.checked) {
      setBusy(true, "Preparing Chrome AI enrichment when available…");
      const aiSummary = await enrichAnalysisWithAi(lastReport).catch(() => null);
      if (aiSummary) {
        lastAiSummary = aiSummary;
        renderAiSummary(aiSummary);
      }
    }

    renderReport(lastReport);
    statusText.textContent = `Analysis complete for ${new URL(tab.url).hostname}`;
  } catch (error) {
    statusText.textContent = `Error: ${error.message}`;
    renderError(error);
  } finally {
    setBusy(false);
    await refreshAiStatus();
  }
}

async function collectProbe(tab) {
  const [{ result }] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: pageProbe
  });

  if (!result) {
    throw new Error("The page probe returned no data. Reload the page and try again.");
  }

  const pageData = result;

  const responseHeaders = await fetchPageHeaders(tab.url);
  const externalScripts = await fetchExternalScripts(pageData.scriptUrls);
  const networkRequests = await fetchNetworkActivity(tab.id);

  return {
    ...pageData,
    pageUrl: tab.url,
    baseUrl: tab.url,
    responseHeaders,
    externalScripts,
    networkRequests
  };
}

async function fetchExternalScripts(urls) {
  const uniqueUrls = [...new Set(urls)].slice(0, 8);
  const results = [];
  for (const url of uniqueUrls) {
    const response = await chrome.runtime.sendMessage({ type: "fetch-script", url });
    if (response?.ok && response.result?.ok) {
      results.push({
        origin: url,
        text: response.result.text,
        contentType: normalizeScriptType(response.result.contentType)
      });
    }
  }
  return results;
}

async function fetchPageHeaders(url) {
  const response = await chrome.runtime.sendMessage({ type: "fetch-page", url });
  if (response?.ok) return response.result.headers;
  return {
    csp: "",
    xFrameOptions: "",
    xContentTypeOptions: "",
    referrerPolicy: ""
  };
}

async function fetchNetworkActivity(tabId) {
  const response = await chrome.runtime.sendMessage({ type: "get-network-activity", tabId });
  if (response?.ok) return response.result;
  return [];
}

function renderReport(report) {
  resetActionPayloads();
  renderOverview(report);
  renderEndpoints(report);
  renderWatchlist();
  renderAmbiguous(report);
  renderXss(report);
  renderRaw(report);
}

function renderOverview(report) {
  const { counts, severityCounts, highlights } = report.overview;
  const tentativeCount = getAiTentativeEndpoints().length;
  panels.overview.innerHTML = `
    <div class="metric-grid">
      <article class="metric">
        <span class="muted">Endpoints</span>
        <strong>${counts.endpoints}</strong>
      </article>
      <article class="metric">
        <span class="muted">XSS Findings</span>
        <strong>${counts.xssFindings}</strong>
      </article>
      <article class="metric">
        <span class="muted">Captured</span>
        <strong>${counts.capturedEndpoints}</strong>
      </article>
      <article class="metric">
        <span class="muted">Inferred</span>
        <strong>${counts.inferredEndpoints}</strong>
      </article>
      <article class="metric">
        <span class="muted">Ambiguous</span>
        <strong>${report.ambiguousCode?.length || 0}</strong>
      </article>
      <article class="metric">
        <span class="muted">AI Tentative</span>
        <strong>${tentativeCount}</strong>
      </article>
      <article class="metric">
        <span class="muted">Watchlist</span>
        <strong>${watchlistItems.length}</strong>
      </article>
      <article class="metric">
        <span class="muted">Scripts Seen</span>
        <strong>${counts.scripts}</strong>
      </article>
      <article class="metric">
        <span class="muted">Forms</span>
        <strong>${counts.forms}</strong>
      </article>
    </div>
    <div class="item-card" style="margin-top: 12px;">
      <h3>Severity snapshot</h3>
      <div class="badge-row">
        <span class="badge high">High ${severityCounts.high}</span>
        <span class="badge medium">Medium ${severityCounts.medium}</span>
        <span class="badge low">Low ${severityCounts.low}</span>
      </div>
      <ul class="list">
        ${highlights.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}
      </ul>
    </div>
  `;
}

function renderEndpoints(report) {
  const tentative = getAiTentativeEndpoints();
  if (!report.endpoints.length && !tentative.length) {
    panels.endpoints.innerHTML = emptyCard("No endpoints were recovered in this pass.");
    return;
  }

  panels.endpoints.innerHTML = `
    <div class="stack">
      ${report.endpoints.map(renderEndpointCard).join("")}
      ${tentative.length ? `
        <article class="item-card">
          <h3>AI Tentative Endpoints</h3>
          <p class="muted">These are AI-assisted promotions from ambiguous code. Treat them as hypotheses until runtime capture or deterministic parsing confirms them.</p>
        </article>
        ${tentative.map(renderTentativeEndpointCard).join("")}
      ` : ""}
    </div>
  `;
}

function renderWatchlist() {
  if (!watchlistItems.length) {
    panels.watchlist.innerHTML = emptyCard("Promote endpoints here to keep a reusable watchlist across analyses.");
    return;
  }

  panels.watchlist.innerHTML = `
    <div class="stack">
      <article class="item-card">
        <h3>Saved Watchlist</h3>
        <p class="muted">These entries persist in extension storage and are useful for endpoints you want to keep retesting.</p>
      </article>
      ${watchlistItems.map(renderWatchlistCard).join("")}
    </div>
  `;
}

function renderAmbiguous(report) {
  const items = report.ambiguousCode || [];
  if (!items.length) {
    panels.ambiguous.innerHTML = emptyCard("The AST resolved the analyzed request shapes without leaving ambiguous request code.");
    return;
  }

  panels.ambiguous.innerHTML = `
    <div class="stack">
      ${items.map(renderAmbiguousCard).join("")}
    </div>
  `;
}

function renderAmbiguousCard(item) {
  const aiInterpretation = findAiInterpretation(item);
  const promoted = findAiTentativeBySource(item.origin);
  const promoteKey = promoted ? storeActionPayload("watchlist", toWatchlistItem(promoted, { sourceType: "ai-tentative" })) : "";
  const copyKey = promoted ? storeActionPayload("copy", buildTentativeCurl(promoted)) : "";
  return `
    <article class="item-card endpoint-card">
      <div class="endpoint-topline">
        <span class="endpoint-method">${escapeHtml(item.kind)}</span>
      </div>
      <div class="badge-row">
        <span class="badge ${severityClassForConfidence(item.confidence)}">Confidence ${escapeHtml(item.confidence)}</span>
        <span class="badge">unresolved</span>
        ${promoted ? `<span class="badge high">promoted</span>` : ""}
      </div>
      <div class="endpoint-meta">
        <p class="muted">Source: ${escapeHtml(item.origin)}</p>
        <p>${escapeHtml(item.reason)}</p>
        <div class="endpoint-evidence">${escapeHtml(item.snippet)}</div>
        ${aiInterpretation ? `
          <div class="item-card" style="margin-top: 8px;">
            <h4>AI Interpretation</h4>
            <div class="badge-row">
              <span class="badge ${severityClassForConfidence(aiInterpretation.confidence)}">${escapeHtml(aiInterpretation.confidence)}</span>
            </div>
            <p>${escapeHtml(aiInterpretation.inference)}</p>
          </div>
        ` : `
          <p class="muted">No AI interpretation available for this snippet yet.</p>
        `}
        ${promoted ? `
          <div class="item-card" style="margin-top: 8px;">
            <h4>AI Tentative Endpoint</h4>
            <div class="badge-row">
              <span class="badge ${severityClassForConfidence(promoted.confidence)}">${escapeHtml(promoted.confidence)}</span>
              <span class="badge">${escapeHtml(promoted.method)}</span>
            </div>
            <code class="endpoint-url">${escapeHtml(promoted.url)}</code>
            <p>${escapeHtml(promoted.rationale)}</p>
            <div class="action-row">
              <button class="action-btn primary-lite" data-action="copy" data-key="${escapeHtml(copyKey)}">Copy curl</button>
              <button class="action-btn warning-lite" data-action="watchlist" data-key="${escapeHtml(promoteKey)}">Promote to watchlist</button>
            </div>
          </div>
        ` : ""}
      </div>
    </article>
  `;
}

function renderTentativeEndpointCard(item) {
  const curl = buildTentativeCurl(item);
  const copyKey = storeActionPayload("copy", curl);
  const watchlistKey = storeActionPayload("watchlist", toWatchlistItem(item, { sourceType: "ai-tentative", curl }));
  return `
    <article class="item-card endpoint-card">
      <div class="endpoint-topline">
        <span class="endpoint-method">${escapeHtml(item.method)}</span>
      </div>
      <code class="endpoint-url">${escapeHtml(item.url)}</code>
      <div class="badge-row">
        <span class="badge ${severityClassForConfidence(item.confidence)}">Confidence ${escapeHtml(item.confidence)}</span>
        <span class="badge">ai-tentative</span>
      </div>
      <div class="endpoint-meta">
        <p class="muted">Source: ${escapeHtml(item.source)}</p>
        <p>${escapeHtml(item.rationale)}</p>
        <div class="action-row">
          <button class="action-btn primary-lite" data-action="copy" data-key="${escapeHtml(copyKey)}">Copy curl</button>
          <button class="action-btn warning-lite" data-action="watchlist" data-key="${escapeHtml(watchlistKey)}">Promote to watchlist</button>
        </div>
      </div>
      <pre>${escapeHtml(curl)}</pre>
    </article>
  `;
}

function renderEndpointCard(endpoint) {
  const copyKey = storeActionPayload("copy", endpoint.curl);
  const watchlistKey = storeActionPayload("watchlist", toWatchlistItem(endpoint));
  const badges = [
    `<span class="badge ${severityClassForConfidence(endpoint.confidence)}">Confidence ${escapeHtml(endpoint.confidence)}</span>`,
    `<span class="badge">${escapeHtml(endpoint.sourceType)}</span>`
  ];

  if (endpoint.statusCode) {
    badges.push(`<span class="badge">${escapeHtml(String(endpoint.statusCode))}</span>`);
  }

  if (endpoint.resourceType && endpoint.resourceType !== endpoint.sourceType) {
    badges.push(`<span class="badge">${escapeHtml(endpoint.resourceType)}</span>`);
  }

  return `
    <article class="item-card endpoint-card">
      <div class="endpoint-topline">
        <span class="endpoint-method">${escapeHtml(endpoint.method)}</span>
      </div>
      <code class="endpoint-url">${escapeHtml(endpoint.url)}</code>
      <div class="badge-row">
        ${badges.join("")}
      </div>
      <div class="endpoint-meta">
        ${endpoint.origin ? `<p class="muted">Source: ${escapeHtml(endpoint.origin)}</p>` : ""}
        ${endpoint.notes.length ? `<p>${escapeHtml(endpoint.notes.join(" • "))}</p>` : `<p class="muted">No extra notes.</p>`}
        ${endpoint.evidence ? `<div class="endpoint-evidence">${escapeHtml(endpoint.evidence)}</div>` : ""}
        <div class="action-row">
          <button class="action-btn primary-lite" data-action="copy" data-key="${escapeHtml(copyKey)}">Copy curl</button>
          <button class="action-btn warning-lite" data-action="watchlist" data-key="${escapeHtml(watchlistKey)}">Promote to watchlist</button>
        </div>
      </div>
      <pre>${escapeHtml(endpoint.curl)}</pre>
    </article>
  `;
}

function renderWatchlistCard(item) {
  const copyKey = storeActionPayload("copy", item.curl);
  return `
    <article class="item-card endpoint-card">
      <div class="endpoint-topline">
        <span class="endpoint-method">${escapeHtml(item.method)}</span>
      </div>
      <code class="endpoint-url">${escapeHtml(item.url)}</code>
      <div class="badge-row">
        <span class="badge ${severityClassForConfidence(item.confidence)}">Confidence ${escapeHtml(item.confidence)}</span>
        <span class="badge">${escapeHtml(item.sourceType)}</span>
      </div>
      <div class="endpoint-meta">
        <p class="muted">Source: ${escapeHtml(item.source || "watchlist")}</p>
        ${item.rationale ? `<p>${escapeHtml(item.rationale)}</p>` : `<p class="muted">Saved for retesting.</p>`}
        <p class="muted">Saved: ${escapeHtml(new Date(item.savedAt).toLocaleString())}</p>
        <div class="action-row">
          <button class="action-btn primary-lite" data-action="copy" data-key="${escapeHtml(copyKey)}">Copy curl</button>
          <button class="action-btn danger-lite" data-action="remove-watchlist" data-id="${escapeHtml(item.id)}">Remove</button>
        </div>
      </div>
      <pre>${escapeHtml(item.curl)}</pre>
    </article>
  `;
}

function renderXss(report) {
  if (!report.xssFindings.length) {
    panels.xss.innerHTML = emptyCard("No XSS-related findings were recovered in this pass.");
    return;
  }

  panels.xss.innerHTML = `
    <div class="stack">
      ${report.xssFindings.map(renderFindingCard).join("")}
    </div>
  `;
}

function renderFindingCard(finding) {
  return `
    <article class="item-card">
      <h4>${escapeHtml(finding.title)}</h4>
      <div class="badge-row">
        <span class="badge ${severityClassForConfidence(finding.severity)}">${escapeHtml(finding.severity)}</span>
        <span class="badge">${escapeHtml(finding.context)}</span>
        <span class="badge">${escapeHtml(finding.sink)}</span>
      </div>
      <p>${escapeHtml(finding.weakness)}</p>
      <ul class="list">
        <li><strong>Source:</strong> ${escapeHtml(finding.source)}</li>
        <li><strong>Evidence:</strong> <span class="mono">${escapeHtml(finding.evidence)}</span></li>
        <li><strong>Fix:</strong> ${escapeHtml(finding.recommendation)}</li>
      </ul>
    </article>
  `;
}

function renderRaw(report) {
  panels.raw.innerHTML = `
    <article class="item-card">
      <h3>Raw structured output</h3>
      <pre>${escapeHtml(JSON.stringify(report, null, 2))}</pre>
    </article>
  `;
}

function renderAiSummary(aiSummary) {
  summaryEl.classList.remove("hidden");
  summaryEl.innerHTML = `
    <p><strong>AI Summary:</strong> ${escapeHtml(aiSummary.summary)}</p>
    <ul class="list">
      ${aiSummary.topRisks.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}
    </ul>
    ${aiSummary.prioritizedFindings?.length ? `
      <div class="item-card" style="margin-top: 12px;">
        <h3>AI Priorities</h3>
        <ul class="list">
          ${aiSummary.prioritizedFindings.map((item) => `<li><strong>${escapeHtml(item.priority.toUpperCase())}</strong> ${escapeHtml(item.title)}: ${escapeHtml(item.rationale)}</li>`).join("")}
        </ul>
      </div>
    ` : ""}
    ${aiSummary.ambiguousInterpretations?.length ? `
      <div class="item-card" style="margin-top: 12px;">
        <h3>AI Code Interpretation</h3>
        <ul class="list">
          ${aiSummary.ambiguousInterpretations.map((item) => `<li><strong>${escapeHtml(item.confidence)}</strong> ${escapeHtml(item.source)}: ${escapeHtml(item.inference)}</li>`).join("")}
        </ul>
      </div>
    ` : ""}
    ${aiSummary.nextSteps?.length ? `
      <div class="item-card" style="margin-top: 12px;">
        <h3>AI Next Steps</h3>
        <ul class="list">
          ${aiSummary.nextSteps.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}
        </ul>
      </div>
    ` : ""}
  `;
}

function renderError(error) {
  panels.overview.innerHTML = emptyCard(`The analyzer failed: ${error.message}`);
  panels.endpoints.innerHTML = emptyCard("No endpoint output.");
  panels.watchlist.innerHTML = emptyCard("No watchlist output.");
  panels.ambiguous.innerHTML = emptyCard("No ambiguous-code output.");
  panels.xss.innerHTML = emptyCard("No XSS output.");
  panels.raw.innerHTML = emptyCard("No raw output.");
}

function renderEmptyState() {
  const text = "Run the analyzer on a loaded tab to populate this view.";
  panels.overview.innerHTML = emptyCard(text);
  panels.endpoints.innerHTML = emptyCard(text);
  renderWatchlist();
  panels.ambiguous.innerHTML = emptyCard(text);
  panels.xss.innerHTML = emptyCard(text);
  panels.raw.innerHTML = emptyCard(text);
}

function emptyCard(text) {
  return `<article class="item-card"><p>${escapeHtml(text)}</p></article>`;
}

function setBusy(isBusy, text = "Idle") {
  analyzeButton.disabled = isBusy;
  statusText.textContent = text;
}

function bindTabs() {
  for (const tab of tabs) {
    tab.addEventListener("click", () => {
      for (const current of tabs) current.classList.remove("active");
      for (const panel of Object.values(panels)) panel.classList.add("hidden");
      tab.classList.add("active");
      panels[tab.dataset.tab].classList.remove("hidden");
    });
  }
}

function severityClassForConfidence(value) {
  if (value === "high") return "high";
  if (value === "medium") return "medium";
  return "low";
}

function findAiInterpretation(item) {
  const interpretations = lastAiSummary?.ambiguousInterpretations || [];
  return interpretations.find((entry) => {
    if (entry.source === item.origin) return true;
    return entry.source.includes(item.origin) || item.origin.includes(entry.source);
  }) || null;
}

function getAiTentativeEndpoints() {
  return (lastAiSummary?.tentativeEndpoints || []).filter((item) => item.confidence === "high");
}

function findAiTentativeBySource(source) {
  return getAiTentativeEndpoints().find((entry) => {
    if (entry.source === source) return true;
    return entry.source.includes(source) || source.includes(entry.source);
  }) || null;
}

function buildTentativeCurl(item) {
  return `curl '${item.url}' \\\n  -X ${item.method}`;
}

function normalizeScriptType(type) {
  return (type || "text/javascript").trim().toLowerCase();
}

function resetActionPayloads() {
  actionPayloads = new Map();
  actionSerial = 0;
}

function storeActionPayload(kind, payload) {
  actionSerial += 1;
  const key = `${kind}-${actionSerial}`;
  actionPayloads.set(key, payload);
  return key;
}

async function handleActionClick(event) {
  const button = event.target.closest("[data-action]");
  if (!button) return;

  const { action, key, id } = button.dataset;
  if (action === "copy") {
    const text = actionPayloads.get(key);
    if (!text) return;
    await navigator.clipboard.writeText(text);
    statusText.textContent = "Copied curl to clipboard.";
    return;
  }

  if (action === "watchlist") {
    const item = actionPayloads.get(key);
    if (!item) return;
    await upsertWatchlist(item);
    statusText.textContent = "Endpoint promoted to watchlist.";
    renderWatchlist();
    renderOverview(lastReport || emptyReport());
    return;
  }

  if (action === "remove-watchlist") {
    await removeWatchlist(id);
    statusText.textContent = "Removed from watchlist.";
    renderWatchlist();
    renderOverview(lastReport || emptyReport());
  }
}

async function loadWatchlist() {
  const stored = await chrome.storage.local.get(WATCHLIST_STORAGE_KEY);
  return stored[WATCHLIST_STORAGE_KEY] || [];
}

async function saveWatchlist() {
  await chrome.storage.local.set({
    [WATCHLIST_STORAGE_KEY]: watchlistItems
  });
}

async function upsertWatchlist(item) {
  const existingIndex = watchlistItems.findIndex((entry) => entry.id === item.id);
  if (existingIndex >= 0) {
    watchlistItems[existingIndex] = {
      ...watchlistItems[existingIndex],
      ...item,
      savedAt: new Date().toISOString()
    };
  } else {
    watchlistItems.unshift({
      ...item,
      savedAt: new Date().toISOString()
    });
  }
  await saveWatchlist();
}

async function removeWatchlist(id) {
  watchlistItems = watchlistItems.filter((item) => item.id !== id);
  await saveWatchlist();
}

function toWatchlistItem(endpoint, overrides = {}) {
  const curl = overrides.curl || endpoint.curl || buildTentativeCurl(endpoint);
  return {
    id: `${endpoint.method} ${endpoint.url}`,
    method: endpoint.method,
    url: endpoint.url,
    curl,
    confidence: endpoint.confidence || "medium",
    sourceType: overrides.sourceType || endpoint.sourceType || "saved",
    source: endpoint.origin || endpoint.source || "",
    rationale: endpoint.rationale || endpoint.evidence || endpoint.notes?.join(" • ") || ""
  };
}

function exportCurrentReport(format) {
  if (!lastReport) {
    statusText.textContent = "Run an analysis before exporting.";
    return;
  }

  const timestamp = new Date().toISOString().replaceAll(":", "-");
  if (format === "json") {
    const payload = {
      report: lastReport,
      ai: lastAiSummary,
      watchlist: watchlistItems
    };
    downloadTextFile(`security-review-${timestamp}.json`, JSON.stringify(payload, null, 2), "application/json");
    statusText.textContent = "Exported JSON report.";
    return;
  }

  const markdown = buildMarkdownExport(lastReport, lastAiSummary, watchlistItems);
  downloadTextFile(`security-review-${timestamp}.md`, markdown, "text/markdown");
  statusText.textContent = "Exported Markdown report.";
}

function downloadTextFile(filename, contents, mimeType) {
  const blob = new Blob([contents], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildMarkdownExport(report, aiSummary, watchlist) {
  const sections = [];
  sections.push(`# Security Review`);
  sections.push(``);
  sections.push(`- Page: ${report.page.url}`);
  sections.push(`- Generated: ${report.generatedAt}`);
  sections.push(`- Endpoints: ${report.endpoints.length}`);
  sections.push(`- XSS findings: ${report.xssFindings.length}`);
  sections.push(`- Ambiguous code: ${(report.ambiguousCode || []).length}`);
  sections.push(``);

  if (aiSummary) {
    sections.push(`## AI Summary`);
    sections.push(``);
    sections.push(aiSummary.summary);
    sections.push(``);
    for (const item of aiSummary.topRisks || []) sections.push(`- ${item}`);
    sections.push(``);
  }

  sections.push(`## Endpoints`);
  sections.push(``);
  for (const endpoint of report.endpoints.slice(0, 25)) {
    sections.push(`### ${endpoint.method} ${endpoint.url}`);
    sections.push(``);
    sections.push(`- Confidence: ${endpoint.confidence}`);
    sections.push(`- Source: ${endpoint.sourceType}`);
    if (endpoint.origin) sections.push(`- Origin: ${endpoint.origin}`);
    if (endpoint.evidence) sections.push(`- Evidence: ${endpoint.evidence}`);
    sections.push(``);
    sections.push("```bash");
    sections.push(endpoint.curl);
    sections.push("```");
    sections.push(``);
  }

  if ((report.ambiguousCode || []).length) {
    sections.push(`## Ambiguous Code`);
    sections.push(``);
    for (const item of report.ambiguousCode.slice(0, 20)) {
      sections.push(`### ${item.kind} ${item.origin}`);
      sections.push(``);
      sections.push(`- Reason: ${item.reason}`);
      sections.push(`- Confidence: ${item.confidence}`);
      sections.push(``);
      sections.push("```js");
      sections.push(item.snippet);
      sections.push("```");
      sections.push(``);
    }
  }

  if (watchlist.length) {
    sections.push(`## Watchlist`);
    sections.push(``);
    for (const item of watchlist) {
      sections.push(`- ${item.method} ${item.url} (${item.confidence})`);
    }
    sections.push(``);
  }

  return sections.join("\n");
}

function emptyReport() {
  return {
    overview: {
      counts: {
        endpoints: 0,
        xssFindings: 0,
        capturedEndpoints: 0,
        inferredEndpoints: 0,
        scripts: 0,
        forms: 0
      },
      severityCounts: { high: 0, medium: 0, low: 0 },
      highlights: []
    },
    ambiguousCode: []
  };
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function pageProbe() {
  const normalizeScriptType = (type) => (type || "text/javascript").trim().toLowerCase();
  const scriptElements = [...document.scripts];
  const inlineScripts = scriptElements
    .filter((script) => !script.src && script.textContent.trim())
    .slice(0, 20)
    .map((script, index) => ({
      origin: `inline-script-${index + 1}`,
      text: script.textContent.slice(0, 120_000),
      contentType: normalizeScriptType(script.type)
    }));

  const scriptUrls = scriptElements
    .map((script) => script.src)
    .filter(Boolean)
    .slice(0, 20);

  const metaCsp = document.querySelector('meta[http-equiv="Content-Security-Policy" i]')?.content || "";

  const forms = [...document.forms].slice(0, 20).map((form) => ({
    action: form.action || "",
    method: (form.method || "GET").toUpperCase(),
    target: form.target || "",
    autocomplete: form.autocomplete || ""
  }));

  const inlineEventHandlers = [...document.querySelectorAll("*")]
    .flatMap((element) =>
      [...element.attributes]
        .filter((attribute) => attribute.name.startsWith("on"))
        .map((attribute) => ({
          tag: element.tagName.toLowerCase(),
          attribute: attribute.name,
          valueSnippet: attribute.value.slice(0, 120)
        }))
    )
    .slice(0, 25);

  const javascriptUrls = [...document.querySelectorAll("[href],[src],[action]")]
    .flatMap((element) =>
      ["href", "src", "action"]
        .map((name) => ({ name, value: element.getAttribute(name) || "" }))
        .filter((item) => /^javascript:/i.test(item.value))
        .map((item) => ({
          tag: element.tagName.toLowerCase(),
          attribute: item.name,
          valueSnippet: item.value.slice(0, 160)
        }))
    )
    .slice(0, 25);

  return {
    title: document.title,
    metaCsp,
    forms,
    scriptUrls,
    inlineScripts,
    inlineEventHandlers,
    javascriptUrls,
    storageKeys: {
      local: safeStorageKeys(localStorage),
      session: safeStorageKeys(sessionStorage)
    }
  };

  function safeStorageKeys(storage) {
    try {
      return Object.keys(storage).slice(0, 50);
    } catch {
      return [];
    }
  }
}
