# Security Policy

## Security Architecture

`dmcaai-mcp` is intentionally built as a zero-dependency Node.js Stdio MCP bridge:

- **No third-party dependencies** (`package.json` has zero `dependencies`).
- **No filesystem writes or shell execution.**
- **Pinned HTTPS origin:** `DMCAAI_API_KEY` is only ever transmitted over HTTPS to `dmcaai.com` (or `http://localhost` / `http://127.0.0.1` for local development/testing).
- **Telegram-verified member keys:** Keys are issued only to authenticated members who have verified their account via `@dmcaaibot`, displayed once upon creation, and stored server-side exclusively as SHA-256 hashes.
- **No autonomous payment execution:** Order creation (`create_dmca_order`) never charges payment methods inside an AI agent.

## Reporting a Vulnerability

If you discover a security issue in `dmcaai-mcp` or the DMCA AI API, please report it responsibly to **[khiet@dmcaai.com](mailto:khiet@dmcaai.com)** with reproduction steps rather than opening a public issue.
