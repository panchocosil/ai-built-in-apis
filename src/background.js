const MAX_REQUESTS_PER_TAB = 80;
const pendingRequests = new Map();
const recentRequestsByTab = new Map();

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!shouldTrack(details)) return;

    const record = getOrCreateRecord(details);
    record.method = details.method;
    record.url = details.url;
    record.type = details.type;
    record.initiator = details.initiator || "";
    record.startedAt = details.timeStamp;
    record.requestBody = extractRequestBody(details.requestBody);
  },
  { urls: ["<all_urls>"] },
  ["requestBody"]
);

chrome.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    if (!shouldTrack(details)) return;

    const record = getOrCreateRecord(details);
    record.requestHeaders = sanitizeHeaders(details.requestHeaders);
  },
  { urls: ["<all_urls>"] },
  ["requestHeaders", "extraHeaders"]
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    if (!shouldTrack(details)) return;

    const record = getOrCreateRecord(details);
    record.statusCode = details.statusCode;
    record.completedAt = details.timeStamp;
    record.responseHeaders = sanitizeHeaders(details.responseHeaders);
    persistCompletedRecord(record);
    pendingRequests.delete(details.requestId);
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders", "extraHeaders"]
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    if (!shouldTrack(details)) return;

    const record = getOrCreateRecord(details);
    record.error = details.error;
    record.completedAt = details.timeStamp;
    persistCompletedRecord(record);
    pendingRequests.delete(details.requestId);
  },
  { urls: ["<all_urls>"] }
);

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "fetch-script") {
    handleFetchScript(message.url)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "fetch-page") {
    handleFetchPage(message.url)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "get-network-activity") {
    sendResponse({
      ok: true,
      result: getRecentRequestsForTab(message.tabId)
    });
    return false;
  }

  if (message?.type === "clear-network-activity") {
    recentRequestsByTab.delete(message.tabId);
    sendResponse({ ok: true });
    return false;
  }

  return false;
});

async function handleFetchScript(url) {
  const response = await fetch(url, {
    credentials: "omit",
    cache: "force-cache"
  });
  const text = await response.text();
  return {
    url,
    ok: response.ok,
    status: response.status,
    contentType: response.headers.get("content-type") || "",
    text: text.slice(0, 250_000)
  };
}

async function handleFetchPage(url) {
  const response = await fetch(url, {
    credentials: "omit",
    cache: "no-store"
  });

  return {
    url,
    ok: response.ok,
    status: response.status,
    headers: {
      csp: response.headers.get("content-security-policy") || "",
      xFrameOptions: response.headers.get("x-frame-options") || "",
      xContentTypeOptions: response.headers.get("x-content-type-options") || "",
      referrerPolicy: response.headers.get("referrer-policy") || ""
    }
  };
}

function shouldTrack(details) {
  if (details.tabId < 0) return false;
  return ["xmlhttprequest", "fetch", "ping"].includes(details.type);
}

function getOrCreateRecord(details) {
  const existing = pendingRequests.get(details.requestId);
  if (existing) return existing;

  const created = {
    requestId: details.requestId,
    tabId: details.tabId,
    method: details.method || "",
    url: details.url || "",
    type: details.type || "",
    initiator: details.initiator || "",
    startedAt: details.timeStamp || Date.now(),
    completedAt: null,
    requestHeaders: [],
    responseHeaders: [],
    requestBody: "",
    statusCode: 0,
    error: ""
  };

  pendingRequests.set(details.requestId, created);
  return created;
}

function persistCompletedRecord(record) {
  const bucket = recentRequestsByTab.get(record.tabId) || [];
  const normalized = {
    method: record.method,
    url: record.url,
    type: record.type,
    initiator: record.initiator,
    startedAt: record.startedAt,
    completedAt: record.completedAt,
    durationMs: record.completedAt && record.startedAt ? Math.max(0, Math.round(record.completedAt - record.startedAt)) : null,
    statusCode: record.statusCode,
    requestHeaders: record.requestHeaders,
    responseHeaders: record.responseHeaders,
    requestBody: record.requestBody,
    error: record.error
  };

  const dedupeKey = `${normalized.method} ${normalized.url} ${normalized.startedAt}`;
  const withoutDupes = bucket.filter((entry) => `${entry.method} ${entry.url} ${entry.startedAt}` !== dedupeKey);
  withoutDupes.unshift(normalized);
  recentRequestsByTab.set(record.tabId, withoutDupes.slice(0, MAX_REQUESTS_PER_TAB));
}

function getRecentRequestsForTab(tabId) {
  return recentRequestsByTab.get(tabId) || [];
}

function sanitizeHeaders(headers = []) {
  return headers
    .filter((header) => header?.name)
    .map((header) => `${header.name}: ${truncate(String(header.value || ""), 220)}`)
    .filter((value) => !/^cookie:/i.test(value))
    .slice(0, 40);
}

function extractRequestBody(requestBody) {
  if (!requestBody) return "";

  if (requestBody.formData) {
    return truncate(JSON.stringify(requestBody.formData), 500);
  }

  if (requestBody.raw?.length) {
    const first = requestBody.raw[0];
    if (first?.bytes) {
      try {
        const decoded = new TextDecoder().decode(first.bytes);
        return truncate(decoded, 500);
      } catch {
        return "<binary body>";
      }
    }
  }

  return "";
}

function truncate(value, maxLength) {
  if (value.length <= maxLength) return value;
  return `${value.slice(0, maxLength)}…`;
}
