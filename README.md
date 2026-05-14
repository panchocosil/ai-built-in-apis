# AI Built-in Security Reviewer

Prototype Chrome Extension MV3 to inspect the active tab and surface:

- endpoint candidates recovered from JavaScript
- reconstructed request shapes with `curl` output
- XSS-related sinks, weak execution contexts, and CSP concerns
- optional enrichment using Chrome Built-in AI (`LanguageModel`) when available

## What it does today

- harvests URLs and paths with a regex inspired by CodeReviewJS / LinkFinder
- parses JavaScript with `acorn` to resolve straightforward `fetch`, `axios`, and `sendBeacon` calls
- looks for `fetch`, `axios`, `XMLHttpRequest`, `sendBeacon`, and wrapper-style calls
- captures real `fetch` / `xhr` / `beacon` traffic from the active tab via `webRequest`
- correlates captured runtime requests with matching static source snippets when possible
- normalizes candidate endpoints and renders sample `curl`
- uses the built-in model, when available, to prioritize findings and interpret unresolved code conservatively
- shows ambiguous request code separately so you can compare deterministic extraction vs AI interpretation
- can promote strong AI-backed hypotheses into tentative endpoints, clearly separated from deterministic results
- supports copying `curl`, promoting endpoints into a persistent watchlist, and exporting findings to JSON or Markdown
- flags risky DOM / JS patterns such as:
  - `innerHTML`
  - `insertAdjacentHTML`
  - `document.write`
  - `srcdoc`
  - `dangerouslySetInnerHTML`
  - `eval`
  - `new Function`
  - inline event handlers
  - `javascript:` URLs
- checks CSP presence from the page response and meta tags

## Load it in Chrome

1. Open `chrome://extensions`
2. Enable `Developer mode`
3. Click `Load unpacked`
4. Select this folder:
   `/Users/panchocosil/tmp/ai-built-in-apis`

## Built-in AI notes

- The popup checks for the extension Prompt API (`LanguageModel`).
- If available, the popup can:
  - summarize the review
  - prioritize findings by security relevance
  - interpret ambiguous code snippets the AST could not fully resolve
- If unavailable, the extension still works with deterministic local analysis.

## Current limitations

- Request reconstruction is heuristic and may use placeholders or partial bodies.
- Runtime traffic capture only sees requests that happened while the extension was loaded, so page interaction still matters.
- AST resolution is intentionally conservative and does not yet understand complex data flow, async wrappers, or obfuscated bundles well.
- The tool highlights likely XSS bypass risk areas defensively, but it does not generate exploit payloads.

## Suggested next steps

1. Expand AST coverage to `XMLHttpRequest`, custom client wrappers, and more template/binary cases.
2. Add richer CSP analysis and source-to-sink correlation.
3. Add export to JSON / Markdown report.
4. Add copy actions for `curl` and structured findings.
