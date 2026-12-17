# DMCA AI MCP Server (`dmcaai-mcp`)

Official **Model Context Protocol (MCP)** server for registered members of **[dmcaai.com](https://dmcaai.com/)**.

Connect **Antigravity**, **Claude Desktop**, **Claude Code**, **Cursor**, or **VS Code** directly to your DMCA AI account to:
- **Check DMCA status (`check_dmca_urls`)** — Scan 1–20 URLs per call across Google Search index status, Harvard Lumen `17 U.S.C. § 512(c)` copyright notices, and HTTP origin health.
- **Order DMCA recovery or takedown (`create_dmca_order`)** — Submit `recovery` (`§ 512(g)` counter-notice), `takedown` (`§ 512(c)`), `protection`, or `consultation` orders with **$0 upfront online payment** (orders stay safely in `PENDING_PAYMENT` until confirmed via Telegram).
- **Track live order status (`get_order_status`)** — Inspect active `APL-...` / `BK-...` orders, per-URL Google re-indexation status, and execution timeline.
- **Manage quota & copyright proofs** — Check remaining daily quota & monitored URLs (`get_account_status`), stamp SHA-256 + RFC 3161 proofs (`stamp_copyright_proof`, `get_copyright_proof`), seal image XMP/IPTC metadata (`seal_image_copyright`), generate Copyright/DMCA policies (`generate_copyright_policy`), and read guides (`fetch_dmcaai_docs`).

> **Zero external dependencies.** Uses Node.js `18+` built-in APIs only (`node:readline` + `fetch`), zero filesystem reads, zero shell execution.

---

## Step 1 — Get Your Member API Key (Telegram Verification Required)

To prevent automated abuse and protect the free member tier (**100 URL checks/day**), API keys require both member registration and 1-click Telegram verification:

1. **Sign in** with Google at **[dmcaai.com/dashboard/?tab=mcp](https://dmcaai.com/dashboard/?tab=mcp)** (or English: [dmcaai.com/en/dashboard/?tab=mcp](https://dmcaai.com/en/dashboard/?tab=mcp)).
2. **Verify via Telegram (`@dmcaaibot`):** Click the **Verify via @dmcaaibot** button inside **Dashboard → MCP & API**, then tap **Start** in Telegram (takes ~5 seconds).
3. **Create your API Key:** Click **Check again** (or refresh) and click **Create Free API Key**. Copy your `dmca_live_...` key immediately — it is displayed once and stored server-side only as a SHA-256 hash.

> API requests using unverified member accounts return `HTTP 403` (`TELEGRAM_VERIFICATION_REQUIRED`) until `@dmcaaibot` verification is completed.

---

## Step 2 — Configure Your AI Client

### Option A (Recommended): Run Directly from GitHub via `npx`

No manual download needed. Add `"dmcaai"` to your MCP configuration:

```json
{
  "mcpServers": {
    "dmcaai": {
      "command": "npx",
      "args": ["-y", "github:dmcaai/dmcaai-mcp"],
      "env": {
        "DMCAAI_API_KEY": "dmca_live_PASTE_YOUR_KEY_HERE"
      }
    }
  }
}
```

#### Config file locations by client

| Client | Config Path |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/mcp_config.json` |
| **Claude Desktop (macOS)** | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| **Claude Desktop (Windows)** | `%APPDATA%\Claude\claude_desktop_config.json` |
| **Claude Code (project)** | `.mcp.json` (prefer `"${DMCAAI_API_KEY}"` from shell env) |
| **Cursor** | `~/.cursor/mcp.json` |
| **VS Code** | `.vscode/mcp.json` (under `"servers"`) |

> **macOS nvm/fnm/asdf tip:** GUI desktop apps may not inherit shell `PATH`. Run `which npx` (or `which node`) in Terminal and replace `"npx"` with the full binary path.

### Option B: Clone Locally or Use Verified Single File

```bash
git clone https://github.com/dmcaai/dmcaai-mcp.git
node dmcaai-mcp/bin/dmcaai-mcp.mjs
```

Or download the single auditable file directly from `https://dmcaai.com/downloads/dmcaai-mcp.mjs` and check its SHA-256 digest shown on [dmcaai.com/en/api/#mcp-server](https://dmcaai.com/en/api/#mcp-server).

---

## Step 3 — Available MCP Tools

| Tool | Auth | Mode | Purpose |
| :--- | :---: | :---: | :--- |
| `check_dmca_urls` | Required | Read-only | Scan 1–20 public HTTP/HTTPS URLs (`SAFE`, `DELETED`, `RISK`, `NOT_INDEXED`) + Harvard Lumen §512(c) notice lookup |
| `create_dmca_order` | Required | Write (no payment) | Submit `recovery` (§512(g)), `takedown` (§512(c)), `protection`, or `consultation` order; held at `PENDING_PAYMENT` for Telegram confirmation |
| `get_order_status` | Required | Read-only | List recent orders or inspect one `APL-...` / `BK-...` order, per-URL Google index status, and timeline |
| `get_account_status` | Required | Read-only | Inspect daily UTC quota usage and 24/7 monitored URLs from your Dashboard |
| `stamp_copyright_proof` | Required | Write | Stamp SHA-256 + RFC 3161 trusted timestamp proof certificate at `dmcaai.com/proof/<id>/` |
| `get_copyright_proof` | Public | Read-only | Verify an existing `PRF-...` / `PRF-IMG-...` certificate |
| `seal_image_copyright` | Required | Write | Losslessly embed Adobe XMP/IPTC copyright metadata into JPEG, PNG, or WebP images |
| `generate_copyright_policy` | Required | Read-only | Generate a Copyright & DMCA Policy page (HTML, Markdown, JSON-LD) |
| `fetch_dmcaai_docs` | Public | Read-only | Fetch public `dmcaai.com` guides in clean Markdown |

---

## Example Prompts

- **Check DMCA removals:**
  > *"Use `dmcaai` (`check_dmca_urls`) to check these URLs for Google DMCA removals and distinguish true `DELETED` strikes from `NOT_INDEXED` pages."*
- **Place a DMCA recovery order (no upfront payment):**
  > *"Create a DMCA recovery order via `dmcaai` for the `DELETED` URLs we just found and give me the Order ID to confirm."*
- **Check order status:**
  > *"Use `dmcaai` (`get_order_status`) to check the latest Google re-indexation progress and timeline for my recent DMCA orders."*

---

## Security & Privacy Guarantees

- **Zero third-party packages:** Auditable single-file Stdio server using Node.js standard library only.
- **Strict origin pinning:** Only sends `DMCAAI_API_KEY` over HTTPS to `dmcaai.com` (or local `localhost`/`127.0.0.1` for testing).
- **SSRF protection:** Blocks private, loopback, link-local, and `.local`/`.internal` target URLs before calling upstream APIs.
- **Secret redaction:** Scrubs `dmca_live_...` tokens and `Bearer` headers from all error messages.
- **No online billing through agents:** `create_dmca_order` never collects payment inside the AI client; all orders stay safely in `PENDING_PAYMENT` until confirmed manually.

See [SECURITY.md](./SECURITY.md) for vulnerability reporting.

---

## Support & Documentation

- **Dashboard & API Keys:** [https://dmcaai.com/dashboard/?tab=mcp](https://dmcaai.com/dashboard/?tab=mcp)
- **REST API & OpenAPI 3.1 Docs:** [https://dmcaai.com/en/api/](https://dmcaai.com/en/api/)
- **Email:** [khiet@dmcaai.com](mailto:khiet@dmcaai.com)
- **License:** [MIT](./LICENSE)
