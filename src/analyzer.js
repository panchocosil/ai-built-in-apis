import { parse } from "../node_modules/acorn/dist/acorn.mjs";
import * as walk from "../node_modules/acorn-walk/dist/walk.mjs";

const LINKFINDER_REGEX = /(?:"|')((?:[a-zA-Z]{1,10}:\/\/|\/\/)[^"'\/]{1,}\.[a-zA-Z]{2,}[^"']{0,}|(?:\/|\.\.\/|\.\/)[^"'><,;| *()(%%$^\/\\\[\]][^"'><,;|()]{1,}|[a-zA-Z0-9_\-\/]{1,}\/[a-zA-Z0-9_\-\/]{1,}\.[a-zA-Z]{1,4}|action(?:[\?|#][^"|']{0,}|)|[a-zA-Z0-9_\-\/]{1,}\/[a-zA-Z0-9_\-\/]{3,}(?:[\?|#][^"|']{0,}|)|[a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:[\?|#][^"|']{0,}|)|[a-zA-Z0-9_\-\.\/]+\/[a-zA-Z0-9_\-\.\/]*[a-zA-Z0-9_\-\.\/])(?:"|')/g;

const SOURCE_PATTERNS = [
  { pattern: /\blocation(?:\.href|\.search|\.hash|\.pathname)?\b/, label: "location" },
  { pattern: /\bdocument\.(?:URL|documentURI|referrer)\b/, label: "document URL/referrer" },
  { pattern: /\bwindow\.name\b/, label: "window.name" },
  { pattern: /\bpostMessage\b/, label: "postMessage" },
  { pattern: /\blocalStorage\b/, label: "localStorage" },
  { pattern: /\bsessionStorage\b/, label: "sessionStorage" }
];

const SINK_PATTERNS = [
  { pattern: /\binnerHTML\s*=/g, sink: "innerHTML", severity: "high", context: "HTML" },
  { pattern: /\bouterHTML\s*=/g, sink: "outerHTML", severity: "high", context: "HTML" },
  { pattern: /\binsertAdjacentHTML\s*\(/g, sink: "insertAdjacentHTML", severity: "high", context: "HTML" },
  { pattern: /\bdocument\.write(?:ln)?\s*\(/g, sink: "document.write", severity: "high", context: "HTML" },
  { pattern: /\bsrcdoc\s*=/g, sink: "srcdoc", severity: "high", context: "HTML" },
  { pattern: /\bdangerouslySetInnerHTML\b/g, sink: "dangerouslySetInnerHTML", severity: "high", context: "HTML" },
  { pattern: /\bv-html\b/g, sink: "v-html", severity: "high", context: "HTML" },
  { pattern: /\bcreateContextualFragment\s*\(/g, sink: "createContextualFragment", severity: "high", context: "HTML" },
  { pattern: /\beval\s*\(/g, sink: "eval", severity: "high", context: "JavaScript" },
  { pattern: /\bnew Function\s*\(/g, sink: "new Function", severity: "high", context: "JavaScript" },
  { pattern: /\bsetAttribute\s*\(/g, sink: "setAttribute", severity: "medium", context: "Attribute" }
];

const NON_EXECUTABLE_SCRIPT_TYPES = new Set([
  "application/ld+json",
  "application/json",
  "importmap",
  "speculationrules",
  "application/importmap+json",
  "application/speculationrules+json"
]);

export function analyzeProbe(probe) {
  const scripts = [...probe.inlineScripts, ...probe.externalScripts].filter(isExecutableScript);
  const endpointCandidates = harvestEndpointCandidates(scripts);
  const astAnalysis = extractAstRequests(scripts, probe.baseUrl);
  const astRequestFindings = astAnalysis.findings;
  const regexRequestFindings = extractStructuredRequests(scripts, probe.baseUrl);
  const requestFindings = dedupeRequestFindings([...astRequestFindings, ...regexRequestFindings]);
  const capturedRequests = correlateCapturedRequests(
    normalizeCapturedRequests(probe.networkRequests || [], probe.baseUrl),
    astRequestFindings
  );
  const endpoints = mergeEndpoints(endpointCandidates, requestFindings, capturedRequests, probe.baseUrl);
  const xssFindings = analyzeXssRisks(probe, scripts);
  const overview = buildOverview(probe, endpoints, xssFindings, scripts.length);

  return {
    generatedAt: new Date().toISOString(),
    page: {
      url: probe.pageUrl,
      title: probe.title
    },
    overview,
    endpoints,
    xssFindings,
    ambiguousCode: astAnalysis.ambiguous,
    analyzedScriptCount: scripts.length,
    raw: {
      metaCsp: probe.metaCsp,
      responseHeaders: probe.responseHeaders,
      forms: probe.forms,
      scriptUrls: probe.scriptUrls,
      storageKeys: probe.storageKeys,
      networkRequests: capturedRequests,
      ambiguousCode: astAnalysis.ambiguous,
      skippedScripts: [...probe.inlineScripts, ...probe.externalScripts]
        .filter((script) => !isExecutableScript(script))
        .map((script) => ({
          origin: script.origin,
          contentType: script.contentType || ""
        }))
    }
  };
}

function harvestEndpointCandidates(scripts) {
  const matches = new Map();

  for (const script of scripts) {
    const found = script.text.match(LINKFINDER_REGEX) || [];
    for (const rawMatch of found) {
      const value = rawMatch.slice(1, -1);
      if (value.length < 3) continue;
      matches.set(value, {
        url: value,
        source: script.origin,
        reason: "regex harvest"
      });
    }
  }

  return [...matches.values()];
}

function extractStructuredRequests(scripts, baseUrl) {
  const findings = [];

  for (const script of scripts) {
    const text = script.text;
    findings.push(...extractFetchCalls(text, script.origin, baseUrl));
    findings.push(...extractAxiosCalls(text, script.origin, baseUrl));
    findings.push(...extractAxiosConfigCalls(text, script.origin, baseUrl));
    findings.push(...extractXhrCalls(text, script.origin, baseUrl));
    findings.push(...extractBeaconCalls(text, script.origin, baseUrl));
    findings.push(...extractWrapperCalls(text, script.origin, baseUrl));
  }

  return findings;
}

function extractAstRequests(scripts, baseUrl) {
  const findings = [];
  const ambiguous = [];

  for (const script of scripts) {
    const result = extractAstRequestsFromScript(script, baseUrl);
    findings.push(...result.findings);
    ambiguous.push(...result.ambiguous);
  }

  return {
    findings,
    ambiguous
  };
}

function extractAstRequestsFromScript(script, baseUrl) {
  const program = parseScript(script.text);
  if (!program) {
    return {
      findings: [],
      ambiguous: [{
        kind: "parse",
        reason: "Script could not be parsed into an AST",
        origin: script.origin,
        snippet: trimEvidence(script.text.slice(0, 220)),
        confidence: "low"
      }]
    };
  }

  const findings = [];
  const ambiguous = [];
  const scope = new Map();

  walk.simple(program, {
    VariableDeclarator(node) {
      if (node.id.type !== "Identifier" || !node.init) return;
      const value = evaluateExpression(node.init, scope);
      if (value !== undefined) scope.set(node.id.name, value);
    },
    AssignmentExpression(node) {
      if (node.left.type !== "Identifier") return;
      const value = evaluateExpression(node.right, scope);
      if (value !== undefined) scope.set(node.left.name, value);
    }
  });

  walk.simple(program, {
    CallExpression(node) {
      const extracted = extractRequestFromAstCall(node, script, baseUrl, scope);
      if (extracted?.type === "request") {
        findings.push(extracted.value);
      } else if (extracted?.type === "ambiguous") {
        ambiguous.push(extracted.value);
      }
    }
  });

  return {
    findings,
    ambiguous
  };
}

function extractRequestFromAstCall(node, script, baseUrl, scope) {
  const callee = describeCallee(node.callee);
  if (!callee) return null;

  if (callee === "fetch" || callee === "window.fetch") {
    const url = evaluateExpression(node.arguments[0], scope);
    if (typeof url !== "string") {
      return {
        type: "ambiguous",
        value: createAmbiguousRecord({
          kind: "fetch",
          reason: "fetch URL could not be resolved statically",
          origin: describeScriptOrigin(script, node),
          snippet: buildAstEvidence(script.text, node),
          confidence: "medium"
        })
      };
    }
    const options = evaluateExpression(node.arguments[1], scope) || {};
    return {
      type: "request",
      value: createRequestRecord({
        method: typeof options.method === "string" ? options.method.toUpperCase() : "GET",
        url,
        headers: objectToHeaders(options.headers),
        body: stringifyStructuredValue(options.body),
        origin: describeScriptOrigin(script, node),
        confidence: "high",
        evidence: buildAstEvidence(script.text, node),
        baseUrl,
        sourceType: "ast",
        transport: "fetch"
      })
    };
  }

  if (callee === "navigator.sendBeacon") {
    const url = evaluateExpression(node.arguments[0], scope);
    if (typeof url !== "string") {
      return {
        type: "ambiguous",
        value: createAmbiguousRecord({
          kind: "sendBeacon",
          reason: "sendBeacon target could not be resolved statically",
          origin: describeScriptOrigin(script, node),
          snippet: buildAstEvidence(script.text, node),
          confidence: "medium"
        })
      };
    }
    return {
      type: "request",
      value: createRequestRecord({
        method: "POST",
        url,
        headers: [],
        body: stringifyStructuredValue(evaluateExpression(node.arguments[1], scope)),
        origin: describeScriptOrigin(script, node),
        confidence: "medium",
        evidence: buildAstEvidence(script.text, node),
        baseUrl,
        sourceType: "ast",
        transport: "sendBeacon"
      })
    };
  }

  if (callee.startsWith("axios.")) {
    const methodName = callee.split(".")[1];
    if (["get", "post", "put", "delete", "patch"].includes(methodName)) {
      const url = evaluateExpression(node.arguments[0], scope);
      if (typeof url !== "string") {
        return {
          type: "ambiguous",
          value: createAmbiguousRecord({
            kind: "axios",
            reason: `axios.${methodName} URL could not be resolved statically`,
            origin: describeScriptOrigin(script, node),
            snippet: buildAstEvidence(script.text, node),
            confidence: "medium"
          })
        };
      }
      const configIndex = ["post", "put", "patch"].includes(methodName) ? 2 : 1;
      const bodyIndex = ["post", "put", "patch"].includes(methodName) ? 1 : -1;
      const config = evaluateExpression(node.arguments[configIndex], scope) || {};
      const body = bodyIndex >= 0 ? evaluateExpression(node.arguments[bodyIndex], scope) : "";
      return {
        type: "request",
        value: createRequestRecord({
          method: methodName.toUpperCase(),
          url,
          headers: objectToHeaders(config.headers),
          body: stringifyStructuredValue(body),
          origin: describeScriptOrigin(script, node),
          confidence: "high",
          evidence: buildAstEvidence(script.text, node),
          baseUrl,
          sourceType: "ast",
          transport: "axios"
        })
      };
    }

    if (methodName === "request") {
      const config = evaluateExpression(node.arguments[0], scope);
      if (!config || typeof config.url !== "string") {
        return {
          type: "ambiguous",
          value: createAmbiguousRecord({
            kind: "axios",
            reason: "axios.request config or URL could not be resolved statically",
            origin: describeScriptOrigin(script, node),
            snippet: buildAstEvidence(script.text, node),
            confidence: "medium"
          })
        };
      }
      return {
        type: "request",
        value: createRequestRecord({
          method: typeof config.method === "string" ? config.method.toUpperCase() : "GET",
          url: config.url,
          headers: objectToHeaders(config.headers),
          body: stringifyStructuredValue(config.body ?? config.data),
          origin: describeScriptOrigin(script, node),
          confidence: "high",
          evidence: buildAstEvidence(script.text, node),
          baseUrl,
          sourceType: "ast",
          transport: "axios"
        })
      };
    }
  }

  if (callee === "axios") {
    const config = evaluateExpression(node.arguments[0], scope);
    if (!config || typeof config.url !== "string") {
      return {
        type: "ambiguous",
        value: createAmbiguousRecord({
          kind: "axios",
          reason: "axios config could not be resolved statically",
          origin: describeScriptOrigin(script, node),
          snippet: buildAstEvidence(script.text, node),
          confidence: "medium"
        })
      };
    }
    return {
      type: "request",
      value: createRequestRecord({
        method: typeof config.method === "string" ? config.method.toUpperCase() : "GET",
        url: config.url,
        headers: objectToHeaders(config.headers),
        body: stringifyStructuredValue(config.body ?? config.data),
        origin: describeScriptOrigin(script, node),
        confidence: "high",
        evidence: buildAstEvidence(script.text, node),
        baseUrl,
        sourceType: "ast",
        transport: "axios"
      })
    };
  }

  return null;
}

function extractFetchCalls(text, origin, baseUrl) {
  const results = [];
  const regex = /fetch\s*\(\s*(['"`])([^'"`]+)\1\s*(?:,\s*\{([\s\S]{0,600}?)\})?\s*\)/g;
  let match;
  while ((match = regex.exec(text))) {
    const config = match[3] || "";
    const method = extractMethod(config) || "GET";
    const headers = extractHeaders(config);
    const body = extractBody(config);
    results.push(createRequestRecord({
      method,
      url: match[2],
      headers,
      body,
      origin,
      confidence: "medium",
      evidence: trimEvidence(match[0]),
      baseUrl,
      sourceType: "fetch"
    }));
  }
  return results;
}

function extractAxiosCalls(text, origin, baseUrl) {
  const results = [];
  const regex = /axios\.(get|post|put|delete|patch)\s*\(\s*(['"`])([^'"`]+)\2\s*(?:,\s*([\s\S]{0,500}?))?\)/g;
  let match;
  while ((match = regex.exec(text))) {
    const verb = match[1].toUpperCase();
    const body = ["POST", "PUT", "PATCH"].includes(verb) ? extractObjectishPayload(match[4] || "") : "";
    results.push(createRequestRecord({
      method: verb,
      url: match[3],
      headers: [],
      body,
      origin,
      confidence: "medium",
      evidence: trimEvidence(match[0]),
      baseUrl,
      sourceType: "axios"
    }));
  }
  return results;
}

function extractAxiosConfigCalls(text, origin, baseUrl) {
  const results = [];
  const regex = /axios\.\w+\s*\(\s*\{([\s\S]{0,700}?)\}\s*\)/g;
  let match;
  while ((match = regex.exec(text))) {
    const config = match[1];
    const url = extractFieldValue(config, "url");
    if (!url) continue;
    const method = (extractFieldValue(config, "method") || "GET").toUpperCase();
    const headers = extractHeaders(config);
    const body = extractBody(config) || extractFieldValue(config, "data");
    results.push(createRequestRecord({
      method,
      url,
      headers,
      body,
      origin,
      confidence: "medium",
      evidence: trimEvidence(match[0]),
      baseUrl,
      sourceType: "axios-config"
    }));
  }
  return results;
}

function extractXhrCalls(text, origin, baseUrl) {
  const results = [];
  const regex = /\.open\s*\(\s*(['"`])([A-Z]+)\1\s*,\s*(['"`])([^'"`]+)\3/g;
  let match;
  while ((match = regex.exec(text))) {
    results.push(createRequestRecord({
      method: match[2],
      url: match[4],
      headers: [],
      body: "",
      origin,
      confidence: "medium",
      evidence: trimEvidence(match[0]),
      baseUrl,
      sourceType: "xhr"
    }));
  }
  return results;
}

function extractBeaconCalls(text, origin, baseUrl) {
  const results = [];
  const regex = /sendBeacon\s*\(\s*(['"`])([^'"`]+)\1\s*(?:,\s*([\s\S]{0,300}?))?\)/g;
  let match;
  while ((match = regex.exec(text))) {
    results.push(createRequestRecord({
      method: "POST",
      url: match[2],
      headers: [],
      body: extractObjectishPayload(match[3] || ""),
      origin,
      confidence: "low",
      evidence: trimEvidence(match[0]),
      baseUrl,
      sourceType: "sendBeacon"
    }));
  }
  return results;
}

function extractWrapperCalls(text, origin, baseUrl) {
  const results = [];
  const regex = /\b(?:request|api|client|http)\w*\s*\(\s*(['"`])([A-Z]+)\1\s*,\s*(['"`])([^'"`]+)\3\s*(?:,\s*([\s\S]{0,300}?))?\)/g;
  let match;
  while ((match = regex.exec(text))) {
    results.push(createRequestRecord({
      method: match[2],
      url: match[4],
      headers: [],
      body: extractObjectishPayload(match[5] || ""),
      origin,
      confidence: "low",
      evidence: trimEvidence(match[0]),
      baseUrl,
      sourceType: "wrapper"
    }));
  }
  return results;
}

function mergeEndpoints(candidates, structured, captured, baseUrl) {
  const map = new Map();

  for (const candidate of candidates) {
    const normalizedUrl = normalizeUrl(candidate.url, baseUrl);
    const key = `ANY ${normalizedUrl}`;
    if (!map.has(key)) {
      const record = {
        method: "ANY",
        url: normalizedUrl,
        sourceType: "regex",
        confidence: "low",
        origin: candidate.source,
        notes: ["Recovered from string harvesting"],
        headers: [],
        body: "",
        evidence: candidate.reason,
        statusCode: 0,
        resourceType: "regex",
        transport: "regex",
        score: 0,
        curl: buildCurl({
          method: "GET",
          url: normalizedUrl,
          headers: [],
          body: ""
        })
      };
      record.score = scoreEndpoint(record);
      map.set(key, record);
    }
  }

  for (const entry of structured) {
    const key = `${entry.method} ${entry.url}`;
    const existing = map.get(key);
    if (existing) {
      existing.notes = unique([...existing.notes, ...entry.notes]);
      existing.headers = unique([...existing.headers, ...entry.headers]);
      if (!existing.body && entry.body) existing.body = entry.body;
      if (existing.confidence === "low") existing.confidence = entry.confidence;
      if (existing.sourceType === "regex") existing.sourceType = entry.sourceType;
      if (!existing.evidence && entry.evidence) existing.evidence = entry.evidence;
      existing.score = Math.max(existing.score || 0, scoreEndpoint({ ...existing, ...entry }));
      existing.curl = buildCurl(existing);
    } else {
      const record = {
        ...entry,
        statusCode: 0,
        resourceType: entry.resourceType || entry.transport || entry.sourceType,
        transport: entry.transport || entry.sourceType,
        score: 0,
        curl: buildCurl(entry)
      };
      record.score = scoreEndpoint(record);
      map.set(key, record);
    }
  }

  for (const entry of captured) {
    const key = `${entry.method} ${entry.url}`;
    const existing = map.get(key);
    if (existing) {
      existing.sourceType = "captured";
      existing.confidence = "high";
      existing.statusCode = entry.statusCode;
      existing.resourceType = entry.resourceType;
      existing.transport = entry.transport || existing.transport;
      existing.durationMs = entry.durationMs;
      existing.headers = unique([...existing.headers, ...entry.headers]);
      if (!existing.body && entry.body) existing.body = entry.body;
      existing.notes = unique([...existing.notes, ...entry.notes]);
      existing.evidence = entry.evidence;
      existing.score = Math.max(existing.score || 0, scoreEndpoint({ ...existing, ...entry }));
      existing.curl = buildCurl(existing);
    } else {
      const record = {
        ...entry,
        sourceType: "captured",
        confidence: "high",
        score: 0,
        curl: buildCurl(entry)
      };
      record.score = scoreEndpoint(record);
      map.set(key, record);
    }
  }

  return [...map.values()]
    .filter((entry) => shouldKeepEndpoint(entry))
    .sort(sortEndpoints)
    .slice(0, 60);
}

function analyzeXssRisks(probe, scripts) {
  const findings = [];
  const combinedScript = scripts.map((script) => script.text).join("\n");

  for (const pattern of SINK_PATTERNS) {
    const matches = [...combinedScript.matchAll(pattern.pattern)];
    if (!matches.length) continue;

    const hasSourceSignal = SOURCE_PATTERNS.some((source) => source.pattern.test(combinedScript));
    findings.push({
      id: `${pattern.sink}-${matches.length}`,
      category: "sink",
      severity: hasSourceSignal ? pattern.severity : downgradeSeverity(pattern.severity),
      sink: pattern.sink,
      source: hasSourceSignal ? "Potential user-controlled source present in script set" : "No obvious source correlated yet",
      context: pattern.context,
      title: `${pattern.sink} reachable in ${pattern.context} context`,
      evidence: trimEvidence(matches[0][0]),
      weakness: buildWeakness(pattern.sink),
      recommendation: buildRecommendation(pattern.sink)
    });
  }

  for (const handler of probe.inlineEventHandlers) {
    findings.push({
      id: `handler-${handler.tag}-${handler.attribute}`,
      category: "dom",
      severity: "medium",
      sink: handler.attribute,
      source: "Inline event handler in DOM",
      context: "Attribute",
      title: `Inline event handler on <${handler.tag}>`,
      evidence: `${handler.attribute}="${handler.valueSnippet}"`,
      weakness: "Inline execution contexts are harder to protect with strict CSP and easier to misuse.",
      recommendation: "Move event logic into JS listeners and prefer a nonce/hash-based CSP."
    });
  }

  for (const href of probe.javascriptUrls) {
    findings.push({
      id: `javascript-url-${href.tag}`,
      category: "dom",
      severity: "high",
      sink: href.attribute,
      source: "javascript: URL present in DOM",
      context: "URL",
      title: `javascript: URL on <${href.tag}>`,
      evidence: href.valueSnippet,
      weakness: "javascript: URLs create executable URL contexts that often survive partial sanitization.",
      recommendation: "Replace javascript: URLs with safe event handlers or ordinary links."
    });
  }

  const cspAssessment = assessCsp(probe);
  if (cspAssessment) findings.push(cspAssessment);

  return findings.sort(sortFindings);
}

function buildOverview(probe, endpoints, xssFindings, analyzedScriptCount) {
  const capturedCount = endpoints.filter((item) => item.sourceType === "captured").length;
  const inferredCount = endpoints.length - capturedCount;
  const severityCounts = {
    high: xssFindings.filter((item) => item.severity === "high").length,
    medium: xssFindings.filter((item) => item.severity === "medium").length,
    low: xssFindings.filter((item) => item.severity === "low").length
  };

  return {
    counts: {
      endpoints: endpoints.length,
      capturedEndpoints: capturedCount,
      inferredEndpoints: inferredCount,
      xssFindings: xssFindings.length,
      scripts: analyzedScriptCount,
      forms: probe.forms.length
    },
    severityCounts,
    highlights: buildHighlights(probe, endpoints, xssFindings)
  };
}

function buildHighlights(probe, endpoints, xssFindings) {
  const highlights = [];
  if (endpoints.some((item) => item.method !== "ANY")) {
    highlights.push("Structured request shapes were recovered from the page JavaScript.");
  }

  if (endpoints.some((item) => item.sourceType === "captured")) {
    highlights.push("Runtime network capture supplied high-confidence request shapes from the active tab.");
  } else if (endpoints.length) {
    highlights.push("Only inferred paths were found; interact with the page and rerun to capture runtime traffic.");
  }

  if (!probe.responseHeaders.csp && !probe.metaCsp) {
    highlights.push("No CSP was observed by the current MVP.");
  }

  if (xssFindings.some((item) => item.severity === "high")) {
    highlights.push("At least one high-severity XSS-related sink or weak execution context was found.");
  }

  if (!highlights.length) {
    highlights.push("No immediately critical patterns were found in the current lightweight pass.");
  }

  return highlights;
}

function assessCsp(probe) {
  const csp = probe.responseHeaders.csp || probe.metaCsp || "";
  if (!csp) {
    return {
      id: "csp-missing",
      category: "policy",
      severity: "medium",
      sink: "Content-Security-Policy",
      source: "Response/meta inspection",
      context: "Policy",
      title: "No CSP detected by the MVP",
      evidence: "Neither response header nor meta CSP was observed.",
      weakness: "Without CSP, HTML injection bugs have fewer browser-level mitigations.",
      recommendation: "Add a strict CSP header and avoid relying on a meta-only policy for critical protections."
    };
  }

  if (/\bunsafe-inline\b/i.test(csp) || /\bunsafe-eval\b/i.test(csp)) {
    return {
      id: "csp-weak",
      category: "policy",
      severity: "high",
      sink: "Content-Security-Policy",
      source: "Response/meta inspection",
      context: "Policy",
      title: "CSP allows inline or eval-like execution",
      evidence: csp,
      weakness: "unsafe-inline and unsafe-eval weaken CSP protections and can make XSS defenses easier to bypass.",
      recommendation: "Move toward nonce/hash-based scripts and remove unsafe-inline / unsafe-eval where possible."
    };
  }

  return null;
}

function createRequestRecord({ method, url, headers, body, origin, confidence, evidence, baseUrl, sourceType, transport }) {
  const normalizedUrl = normalizeUrl(url, baseUrl);
  const record = {
    method,
    url: normalizedUrl,
    sourceType,
    confidence,
    origin,
    headers: unique(headers),
    body: sanitizeBody(body),
    evidence,
    notes: buildRequestNotes(normalizedUrl, body, headers),
    statusCode: 0,
    resourceType: transport || sourceType,
    transport: transport || sourceType
  };
  record.score = scoreEndpoint(record);
  return record;
}

function buildRequestNotes(url, body, headers) {
  const notes = [];
  if (/[<{]/.test(body || "")) notes.push("Body contains dynamic or object-like content");
  if (headers.some((header) => /authorization|token|cookie|csrf/i.test(header))) {
    notes.push("Authentication or anti-CSRF header likely involved");
  }
  if (/\?/.test(url)) notes.push("Query string present");
  return notes;
}

function normalizeCapturedRequests(requests, baseUrl) {
  return requests.map((request) => {
    const normalizedUrl = normalizeUrl(request.url, baseUrl);
    const notes = buildRequestNotes(normalizedUrl, request.requestBody, request.requestHeaders);
    if (request.statusCode) notes.push(`HTTP ${request.statusCode}`);
    if (request.durationMs != null) notes.push(`${request.durationMs} ms`);

    const record = {
      method: request.method || "GET",
      url: normalizedUrl,
      sourceType: "captured",
      confidence: "high",
      origin: request.initiator || "runtime capture",
      headers: unique([...(request.requestHeaders || []), ...extractUsefulResponseHints(request.responseHeaders || [])]),
      body: sanitizeBody(request.requestBody || ""),
      evidence: request.error ? `Request error: ${request.error}` : `${request.resourceType || request.type || "request"} captured from active tab`,
      notes,
      statusCode: request.statusCode || 0,
      durationMs: request.durationMs ?? null,
      resourceType: request.type || "request",
      transport: request.type || "request"
    };
    record.score = scoreEndpoint(record) + 80;
    return record;
  });
}

function correlateCapturedRequests(capturedRequests, astRequests) {
  return capturedRequests.map((captured) => {
    const match = findBestAstMatch(captured, astRequests);
    if (!match) return captured;

    return {
      ...captured,
      evidence: `Captured request matched AST snippet in ${match.origin}`,
      notes: unique([
        ...captured.notes,
        `Matched static source`,
        match.evidence
      ]),
      body: captured.body || match.body,
      headers: unique([...captured.headers, ...match.headers])
    };
  });
}

function findBestAstMatch(captured, astRequests) {
  const capturedUrl = safeUrl(captured.url);
  if (!capturedUrl) return null;

  return astRequests.find((candidate) => {
    if (candidate.method !== captured.method) return false;
    const candidateUrl = safeUrl(candidate.url);
    if (!candidateUrl) return candidate.url === captured.url;
    return candidateUrl.origin === capturedUrl.origin && candidateUrl.pathname === capturedUrl.pathname;
  }) || null;
}

function extractUsefulResponseHints(headers) {
  return headers.filter((header) => /^(content-type|x-requested-with|access-control-allow-origin):/i.test(header));
}

function buildCurl(entry) {
  const method = entry.method === "ANY" ? "GET" : entry.method;
  const parts = [`curl '${entry.url}'`, `-X ${method}`];
  for (const header of entry.headers) {
    parts.push(`-H '${header}'`);
  }
  if (entry.body) {
    parts.push(`--data-raw '${escapeSingleQuotes(entry.body)}'`);
  }
  return parts.join(" \\\n  ");
}

function extractMethod(config) {
  return extractFieldValue(config, "method")?.toUpperCase() || "";
}

function extractHeaders(config) {
  const headerRegex = /['"`]([A-Za-z0-9\-]+)['"`]\s*:\s*(['"`])([^'"`]+)\2/g;
  const headers = [];
  let match;
  while ((match = headerRegex.exec(config))) {
    headers.push(`${match[1]}: ${match[3]}`);
  }
  return headers;
}

function extractBody(config) {
  return extractFieldValue(config, "body") || extractFieldValue(config, "data") || "";
}

function extractFieldValue(text, field) {
  const regex = new RegExp(`${field}\\s*:\\s*(['"\`])([^'"\\\`]{0,300})\\1`);
  const match = text.match(regex);
  if (match) return match[2];

  const objectRegex = new RegExp(`${field}\\s*:\\s*(\\{[\\s\\S]{0,180}?\\}|\\[[\\s\\S]{0,180}?\\])`);
  const objectMatch = text.match(objectRegex);
  return objectMatch ? objectMatch[1] : "";
}

function extractObjectishPayload(text) {
  const payload = text.trim();
  if (!payload) return "";
  return sanitizeBody(payload.slice(0, 220));
}

function sanitizeBody(body) {
  return body.replace(/\s+/g, " ").trim();
}

function normalizeUrl(url, baseUrl) {
  try {
    return new URL(url, baseUrl).toString();
  } catch {
    return url;
  }
}

function scoreEndpoint(entry) {
  let score = 0;
  const url = entry.url.toLowerCase();
  const method = entry.method.toUpperCase();
  const headers = entry.headers.join(" ").toLowerCase();
  const body = (entry.body || "").toLowerCase();

  if (entry.sourceType === "captured") score += 120;
  if (entry.sourceType === "ast") score += 50;
  if (entry.sourceType !== "regex") score += 25;
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) score += 30;
  if (url.includes("/api/")) score += 35;
  if (url.includes("/graphql")) score += 40;
  if (/[?&](page|limit|offset|sort|search|token|id)=/.test(url)) score += 12;
  if (/\/v\d+\//.test(url)) score += 10;
  if (headers.includes("application/json")) score += 14;
  if (/authorization|csrf|token|bearer|api-key/.test(headers)) score += 20;
  if (body) score += 14;
  if (entry.statusCode >= 200 && entry.statusCode < 500) score += 8;
  if (isLikelyAsset(url)) score -= 40;
  if (isLikelyStaticPage(url)) score -= 22;
  if (entry.method === "ANY") score -= 18;

  return score;
}

function shouldKeepEndpoint(entry) {
  if (entry.sourceType === "captured") return true;
  if (entry.sourceType === "ast") return true;
  if (entry.score >= 28) return true;
  return false;
}

function dedupeRequestFindings(findings) {
  const map = new Map();

  for (const finding of findings) {
    const key = `${finding.method} ${finding.url}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, finding);
      continue;
    }

    if (existing.sourceType !== "ast" && finding.sourceType === "ast") {
      map.set(key, {
        ...finding,
        headers: unique([...existing.headers, ...finding.headers]),
        notes: unique([...existing.notes, ...finding.notes])
      });
      continue;
    }

    existing.headers = unique([...existing.headers, ...finding.headers]);
    existing.notes = unique([...existing.notes, ...finding.notes]);
    if (!existing.body && finding.body) existing.body = finding.body;
  }

  return [...map.values()];
}

function createAmbiguousRecord({ kind, reason, origin, snippet, confidence }) {
  return {
    kind,
    reason,
    origin,
    snippet,
    confidence
  };
}

function parseScript(text) {
  try {
    return parse(text, {
      ecmaVersion: "latest",
      sourceType: "module",
      locations: true
    });
  } catch {
    try {
      return parse(text, {
        ecmaVersion: "latest",
        sourceType: "script",
        locations: true
      });
    } catch {
      return null;
    }
  }
}

function evaluateExpression(node, scope) {
  if (!node) return undefined;

  switch (node.type) {
    case "Literal":
      return node.value;
    case "TemplateLiteral":
      return evaluateTemplateLiteral(node, scope);
    case "Identifier":
      return scope.get(node.name);
    case "BinaryExpression":
      if (node.operator !== "+") return undefined;
      return joinEvaluatedValues(evaluateExpression(node.left, scope), evaluateExpression(node.right, scope));
    case "ObjectExpression":
      return evaluateObjectExpression(node, scope);
    case "ArrayExpression":
      return node.elements.map((element) => evaluateExpression(element, scope)).filter((value) => value !== undefined);
    case "CallExpression":
      return evaluateKnownCall(node, scope);
    case "MemberExpression":
      return evaluateMemberExpression(node, scope);
    case "ConditionalExpression":
      return evaluateExpression(node.consequent, scope) ?? evaluateExpression(node.alternate, scope);
    default:
      return undefined;
  }
}

function evaluateTemplateLiteral(node, scope) {
  let built = "";
  for (let index = 0; index < node.quasis.length; index += 1) {
    built += node.quasis[index].value.cooked || "";
    if (node.expressions[index]) {
      const value = evaluateExpression(node.expressions[index], scope);
      if (value === undefined) return undefined;
      built += typeof value === "string" ? value : JSON.stringify(value);
    }
  }
  return built;
}

function joinEvaluatedValues(left, right) {
  if (left === undefined || right === undefined) return undefined;
  return `${left}${right}`;
}

function evaluateObjectExpression(node, scope) {
  const result = {};
  for (const property of node.properties) {
    if (property.type !== "Property") continue;
    const key = property.key.type === "Identifier" ? property.key.name : String(property.key.value);
    const value = evaluateExpression(property.value, scope);
    if (value !== undefined) result[key] = value;
  }
  return result;
}

function evaluateMemberExpression(node, scope) {
  const objectValue = evaluateExpression(node.object, scope);
  const propertyName = node.computed ? evaluateExpression(node.property, scope) : node.property.name;
  if (!objectValue || typeof objectValue !== "object" || propertyName === undefined) return undefined;
  return objectValue[propertyName];
}

function evaluateKnownCall(node, scope) {
  const callee = describeCallee(node.callee);
  if (callee === "JSON.stringify") {
    const value = evaluateExpression(node.arguments[0], scope);
    if (value === undefined) return undefined;
    try {
      return JSON.stringify(value);
    } catch {
      return undefined;
    }
  }

  if (callee?.endsWith(".stringify")) {
    const value = evaluateExpression(node.arguments[0], scope);
    if (value && typeof value === "object") {
      return new URLSearchParams(value).toString();
    }
  }

  if (callee === "Headers" || callee === "new Headers") {
    const value = evaluateExpression(node.arguments[0], scope);
    return value && typeof value === "object" ? value : undefined;
  }

  return undefined;
}

function describeCallee(node) {
  if (!node) return "";
  if (node.type === "Identifier") return node.name;
  if (node.type === "MemberExpression") {
    const object = describeCallee(node.object);
    const property = node.computed ? "" : describeCallee(node.property);
    return object && property ? `${object}.${property}` : object;
  }
  return "";
}

function objectToHeaders(headers) {
  if (!headers || typeof headers !== "object") return [];
  return Object.entries(headers).map(([key, value]) => `${key}: ${String(value)}`);
}

function stringifyStructuredValue(value) {
  if (value === undefined || value === null || value === "") return "";
  if (typeof value === "string") return sanitizeBody(value);
  try {
    return sanitizeBody(JSON.stringify(value));
  } catch {
    return "";
  }
}

function describeScriptOrigin(script, node) {
  if (!node?.loc?.start) return script.origin;
  return `${script.origin}:${node.loc.start.line}`;
}

function buildAstEvidence(text, node) {
  return trimEvidence(text.slice(node.start, node.end));
}

function safeUrl(url) {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

function isExecutableScript(script) {
  const rawType = (script.contentType || "").trim().toLowerCase();
  if (!rawType) return true;
  return !NON_EXECUTABLE_SCRIPT_TYPES.has(rawType);
}

function isLikelyAsset(url) {
  return /\.(?:css|png|jpe?g|gif|svg|woff2?|ttf|ico|map)(?:[?#]|$)/i.test(url);
}

function isLikelyStaticPage(url) {
  return /\/(?:terminos|terms|privacy|politica|planes|plan|about|contacto|contact|faq)(?:[/?#-]|$)/i.test(url);
}

function trimEvidence(value) {
  return value.replace(/\s+/g, " ").trim().slice(0, 220);
}

function buildWeakness(sink) {
  if (["innerHTML", "outerHTML", "insertAdjacentHTML", "dangerouslySetInnerHTML", "v-html", "document.write", "srcdoc"].includes(sink)) {
    return "Executable HTML contexts can become XSS if attacker-controlled input reaches them with partial sanitization.";
  }
  if (sink === "setAttribute") {
    return "setAttribute can become dangerous when used on handler, URL, or sensitive attributes with user-controlled data.";
  }
  return "This execution sink is commonly involved in XSS or code-injection chains.";
}

function buildRecommendation(sink) {
  if (["innerHTML", "outerHTML", "insertAdjacentHTML", "dangerouslySetInnerHTML", "v-html", "document.write", "srcdoc"].includes(sink)) {
    return "Prefer safe text insertion, context-aware templating, and a strict CSP. If HTML rendering is unavoidable, sanitize for the exact output context.";
  }
  if (sink === "setAttribute") {
    return "Avoid setting executable or URL-like attributes from untrusted data without strict validation and allowlists.";
  }
  return "Reduce dynamic execution, remove attacker influence from the sink, and add context-appropriate validation plus CSP hardening.";
}

function sortEndpoints(a, b) {
  return (b.score || 0) - (a.score || 0) || a.url.localeCompare(b.url) || a.method.localeCompare(b.method);
}

function sortFindings(a, b) {
  const weight = { high: 0, medium: 1, low: 2 };
  return weight[a.severity] - weight[b.severity] || a.title.localeCompare(b.title);
}

function downgradeSeverity(severity) {
  if (severity === "high") return "medium";
  if (severity === "medium") return "low";
  return severity;
}

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function escapeSingleQuotes(value) {
  return value.replace(/'/g, `'\\''`);
}
