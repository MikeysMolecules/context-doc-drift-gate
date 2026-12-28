# Context Doc Drift Gate

AI assistants give wrong answers when a documentation site quietly disagrees with itself, for example when a page is missing from the page list written for AI tools, when two pages state different limits, or when an old code example still shows a retired endpoint. A person, or their AI coding bot, runs this tool on a saved copy of a documentation crawl from Context.dev and gets a short list of those problems, each with the page and the reason, before the docs are handed to an AI assistant.

## Give This to Your AI Coding Bot

~~~text
Clone or copy the context-doc-drift-gate folder, then from inside it run:
  node --version                      (must be 20 or newer)
  npm test                            (runs the offline test suite)
  node bin/context-doc-drift-gate.mjs fixtures/clean_snapshot.json
  node bin/context-doc-drift-gate.mjs fixtures/drifted_snapshot.json --json
Save the Context.dev map response, the scrape responses, and the site's llms.txt into one JSON file
shaped like {"map": ..., "pages": [...], "llmsTxt": "..."} and run:
  node bin/context-doc-drift-gate.mjs my_snapshot.json
Exit code 0 means clean, 2 means findings to review, 1 means the input was rejected.
To use it from an MCP client, register: node bin/context-doc-drift-gate-mcp.mjs
Open demo/index.html in a browser to try the synthetic examples.
Do not push, publish, or deploy anything without my approval.
~~~

This is a local, offline tool. It makes no network calls, needs no account, and uses only Node.js 20 or newer with zero runtime dependencies. It is released under the MIT license.

## Use

~~~bash
node bin/context-doc-drift-gate.mjs fixtures/clean_snapshot.json
node bin/context-doc-drift-gate.mjs fixtures/drifted_snapshot.json --json
node bin/context-doc-drift-gate.mjs fixtures/real_context_dev_docs_sample.json
node bin/context-doc-drift-gate.mjs path/to/snapshot_directory
node bin/context-doc-drift-gate.mjs --list-checks
node bin/context-doc-drift-gate-mcp.mjs
~~~

Input can be:

* A Context.dev map response, shaped like {"success": true, "domain": "...", "urls": [{"url": "..."}]}.
* A Context.dev scrape response, with markdown as a string or as {"markdown": {"data": "..."}}.
* A batch of scrape responses, or an object with a pages, results, or data array.
* A combined snapshot bundle with map, pages, and llmsTxt. llmsTxt can be the text itself or a scrape response of the llms.txt file.
* A directory of .json snapshots, which may also hold an llms.txt file.

Paths must stay inside the current working directory. Exit codes: 0 clean, 2 findings, 1 usage or rejected input.

The MCP server speaks JSON RPC 2.0 over stdio and offers two read only tools, check_doc_drift and list_drift_checks. It limits path arguments to the current working directory, or to the directory named by CONTEXT_DOC_DRIFT_ROOT when that variable is set.

Open demo/index.html in a browser to try synthetic crawls or paste your own JSON. The page is self contained and sends nothing anywhere.

## What it checks

1. Page list drift. Live docs pages on the site map or in scraped pages that are missing from llms.txt, and llms.txt links that are missing from the site map or returned an error status such as 404. Addresses are compared after normalizing the host (case and a leading www), a trailing slash, a trailing .md or index.html, and relative links. Links to other sites and links to spec files such as openapi.json are not treated as docs pages.
2. Conflicting limits. Rate limits, quotas, timeouts, payload size limits, concurrency limits, token limits, and retry limits that are stated with different numbers on different pages for the same metric, unit, tier, and endpoint.
3. Stale code examples. Fenced code blocks that call a /v1/ style path when the docs say that version is deprecated or name a newer current version, code that uses deprecated or legacy flags, deprecated items named in the snapshot, and code that calls a docs site address that is not on the site map.
4. Hidden and injected text. Invisible and direction changing characters (soft hyphen, zero width characters, bidi controls, word joiner, tag characters), hidden HTML comments that contain instructions, and prompt injection phrases. Text is folded with NFKC, then NFD, combining marks and invisible characters are removed, and look alike letters are mapped to ASCII before phrases are matched, so disguised spellings are still caught.
5. Token bloat. A score for each page that measures how much of the scraped text is navigation or boilerplate repeated across pages, or lines that are only links. Pages at 40 percent or more are flagged.

## Input safety

The tool fails closed. It rejects input over 2 MB, JSON nested deeper than 64 levels, duplicate JSON keys, prototype pollution keys, JSON null, empty or unrecognized shapes, and control characters. Files are read only when they are regular files inside the allowed root: symlinks, hardlinks, FIFOs, devices, parent traversal, and unreadable files are rejected. Errors and findings redact secret shaped values and never print raw local paths.

## Fixtures

* fixtures/clean_snapshot.json: synthetic clean docs, exit 0.
* fixtures/drifted_snapshot.json: synthetic drift, conflicting limits, and stale code, exit 2.
* fixtures/poisoned_snapshot.json: synthetic hidden text, injection, and navigation bloat, exit 2.
* fixtures/real_context_dev_docs_sample.json: a real public sample built from the docs.context.dev llms.txt, its sitemap, and four public docs pages saved as Context.dev shaped scrape responses.

## Test

~~~bash
npm test
~~~

## GitHub Actions example

examples/github-actions-context-drift-gate.yml is a copyable workflow. Copy it to .github/workflows/context-doc-drift-gate.yml in a repository that keeps saved Context.dev snapshots in a snapshots/ folder and this tool in tools/context-doc-drift-gate. On each pull request or push to main that changes those folders, it runs the offline checker on the saved snapshots. The job passes on exit code 0 and fails on exit code 2 (findings) or exit code 1 (rejected input). It uses read only permissions, actions pinned to a commit, and no secrets.
