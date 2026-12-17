#!/usr/bin/env node
/**
 * DMCA AI Official MCP Server (Stdio Transport, Zero Dependencies)
 * Connects Antigravity, Claude Desktop, Claude Code, and Cursor to dmcaai.com.
 *
 * Security guarantees:
 * - Zero third-party dependencies, zero filesystem access, zero shell execution.
 * - API key stays in local env (`DMCAAI_API_KEY`), sent only over HTTPS to pinned origin.
 * - Rejects private/loopback target URLs and scrubs tokens from all error output.
 *
 * GitHub repository: https://github.com/dmcaai/dmcaai-mcp
 * Get your free API key (100 checks/day):
 *   1. Sign in at https://dmcaai.com/dashboard/
 *   2. Verify your member account via Telegram (@dmcaaibot)
 *   3. Create your key in Dashboard -> MCP & API
 */

import readline from "node:readline";

const SERVER_INFO = {
	name: "dmcaai-mcp",
	version: "1.2.0",
};

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const ALLOWED_BASE_HOSTS = new Set(["dmcaai.com", "www.dmcaai.com", "dmcaai.khietvidai.workers.dev"]);
const ALLOWED_HL = new Set(["vi", "en", "uk", "ru"]);
const ALLOWED_ORDER_TYPES = new Set(["recovery", "takedown", "protection", "consultation"]);
const REQUEST_TIMEOUT_MS = 30_000;
const PRIVATE_HOST_RE =
	/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[::1\]|::1|metadata\.google|169\.254\.|fc00:|fe80:)/i;

function redactSecrets(text) {
	return String(text ?? "")
		.replace(/dmca_live_[a-f0-9]{6,}/gi, "dmca_live_[REDACTED]")
		.replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]");
}

function resolveBaseUrl() {
	const raw = (process.env.DMCAAI_BASE_URL || "").trim();
	if (!raw) return "https://dmcaai.com";
	let parsed;
	try {
		parsed = new URL(raw);
	} catch {
		throw new Error("Invalid DMCAAI_BASE_URL");
	}
	const host = parsed.hostname.toLowerCase();
	const isProdHost = parsed.protocol === "https:" && ALLOWED_BASE_HOSTS.has(host);
	const isLocalDev = parsed.protocol === "http:" && (host === "localhost" || host === "127.0.0.1");
	if (!isProdHost && !isLocalDev) {
		throw new Error(`Untrusted DMCAAI_BASE_URL host: ${host}. Only dmcaai.com, workers.dev preview, or localhost allowed.`);
	}
	return parsed.origin;
}

function getApiKey() {
	const key = (process.env.DMCAAI_API_KEY || "").trim();
	if (!/^dmca_live_[a-f0-9]{32}$/i.test(key)) {
		return null;
	}
	return key;
}

function assertPublicTargetUrl(raw) {
	let parsed;
	try {
		parsed = new URL(String(raw || "").trim());
	} catch {
		throw new Error(`Invalid URL: ${String(raw).slice(0, 120)}`);
	}
	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
		throw new Error(`Unsupported URL protocol (${parsed.protocol}): must be http or https`);
	}
	const host = parsed.hostname.toLowerCase();
	if (!host || PRIVATE_HOST_RE.test(host) || host.endsWith(".local") || host.endsWith(".internal")) {
		throw new Error(`Blocked private or local target hostname: ${host}`);
	}
	if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
		const [a, b] = host.split(".").map(Number);
		if (
			a === 0 ||
			a === 10 ||
			a === 127 ||
			(a === 169 && b === 254) ||
			(a === 172 && b >= 16 && b <= 31) ||
			(a === 192 && b === 168)
		) {
			throw new Error(`Blocked private IPv4 address: ${host}`);
		}
	}
	return parsed.href;
}

async function fetchJson(url, options = {}) {
	const res = await fetch(url, {
		...options,
		headers: {
			"User-Agent": `${SERVER_INFO.name}/${SERVER_INFO.version}`,
			...(options.headers || {}),
		},
		signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
	});
	const text = await res.text();
	let data;
	try {
		data = JSON.parse(text);
	} catch {
		data = { raw: text.slice(0, 600) };
	}
	return { status: res.status, ok: res.ok, data };
}

const TOOLS = [
	{
		name: "check_dmca_urls",
		description:
			"Scan 1 to 20 public URLs using DMCA AI 3-Layer S.C.A.N. (Google SERP index, Harvard Lumen §512(c) takedown notices, HTTP origin status). Requires DMCAAI_API_KEY env var from https://dmcaai.com/dashboard/.",
		inputSchema: {
			type: "object",
			properties: {
				urls: {
					type: "array",
					items: { type: "string" },
					minItems: 1,
					maxItems: 20,
					description: "List of public http/https URLs to check (max 20 per call).",
				},
				hl: {
					type: "string",
					enum: ["vi", "en", "uk", "ru"],
					default: "vi",
					description: "Google SERP language for DMCA notice detection (default: vi).",
				},
			},
			required: ["urls"],
		},
		annotations: {
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: false,
			openWorldHint: true,
		},
	},
	{
		name: "get_account_status",
		description:
			"Read your DMCA AI API daily quota usage and retrieve your 24/7 monitored URLs list configured in /dashboard/. Requires DMCAAI_API_KEY env var.",
		inputSchema: {
			type: "object",
			properties: {
				include_monitored_urls: {
					type: "boolean",
					default: true,
					description: "Include monitored URLs saved in your DMCA AI dashboard.",
				},
			},
		},
		annotations: {
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
	},
	{
		name: "fetch_dmcaai_docs",
		description:
			"Fetch a public page or guide from dmcaai.com in compact Markdown format (via Accept: text/markdown), such as /en/api/, /en/dmca-counter-notice/, /check-dmca/, or /llms.txt. No API key required.",
		inputSchema: {
			type: "object",
			properties: {
				path: {
					type: "string",
					description: "Path starting with '/' (e.g. '/en/api/') or full URL on dmcaai.com.",
				},
			},
			required: ["path"],
		},
		annotations: {
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
	},
	{
		name: "create_dmca_order",
		description:
			"Submit a DMCA recovery (§512(g) counter-notice), DMCA takedown (§512(c)), Active Shield protection, or custom consultation order WITHOUT online payment. Orders are held safely at PENDING_PAYMENT and handled separately via Telegram (@dmcaai). Always ask the user to confirm order_type and URLs before invoking.",
		inputSchema: {
			type: "object",
			properties: {
				order_type: {
					type: "string",
					enum: ["recovery", "takedown", "protection", "consultation"],
					description:
						"'recovery': 17 U.S.C. §512(g) counter-notice for de-indexed URLs; 'takedown': §512(c) clone/infringement removal; 'protection': Active Shield badge & monitoring; 'consultation': custom case audit.",
				},
				urls: {
					type: "array",
					items: { type: "string" },
					minItems: 1,
					maxItems: 20,
					description: "1 to 20 public HTTP/HTTPS URLs related to this order.",
				},
				contact: {
					type: "string",
					description: "Optional Telegram @username, Zalo, WhatsApp, or phone handle for faster coordination.",
				},
				notes: {
					type: "string",
					description: "Optional case details, infringement source URLs, or context for the DMCA AI team.",
				},
				currency: {
					type: "string",
					enum: ["VND", "USD"],
					description: "Optional estimated quote display currency (no upfront online charge).",
				},
				lang: {
					type: "string",
					enum: ["vi", "en", "uk"],
					description: "Preferred confirmation language ('vi', 'en', or 'uk').",
				},
			},
			required: ["order_type", "urls"],
		},
		annotations: {
			readOnlyHint: false,
			destructiveHint: false,
			idempotentHint: false,
			openWorldHint: false,
		},
	},
	{
		name: "get_order_status",
		description:
			"Check live order status, Telegram activation state, per-URL Google index progress, and execution timeline for orders under your API key account. Omit order_id to list recent orders.",
		inputSchema: {
			type: "object",
			properties: {
				order_id: {
					type: "string",
					description: "Optional order ID (e.g. 'APL-A1B2C3D4' or 'BK-E5F6G7H8') to inspect a single order.",
				},
				limit: {
					type: "integer",
					minimum: 1,
					maximum: 50,
					description: "Maximum recent orders to return when order_id is omitted (default 20).",
				},
			},
		},
		annotations: {
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
	},
	{
		name: "stamp_copyright_proof",
		description:
			"Capture a public URL snapshot (or pre-publish raw_text), compute its SHA-256 fingerprint, anchor an independent RFC 3161 Trusted Timestamp (.tsr), optionally trigger a Wayback Machine backup, and issue a public verification certificate at https://dmcaai.com/proof/<id>/. Requires DMCAAI_API_KEY env var.",
		inputSchema: {
			type: "object",
			properties: {
				url: {
					type: "string",
					description: "Public HTTP/HTTPS URL of the page or article to timestamp.",
				},
				owner_name: {
					type: "string",
					description: "Optional copyright holder / business name to record in the certificate.",
				},
				title: {
					type: "string",
					description: "Optional custom title override.",
				},
				raw_text: {
					type: "string",
					description: "Optional plain text to stamp directly instead of fetching the live URL.",
				},
				include_tsa: {
					type: "boolean",
					default: true,
					description: "Anchor SHA-256 digest to an independent RFC 3161 Timestamp Authority (default: true).",
				},
				include_wayback: {
					type: "boolean",
					default: false,
					description: "Also trigger a best-effort Internet Archive Wayback Machine backup (default: false).",
				},
			},
			required: ["url"],
		},
		annotations: {
			readOnlyHint: false,
			destructiveHint: false,
			idempotentHint: false,
			openWorldHint: true,
		},
	},
	{
		name: "get_copyright_proof",
		description:
			"Verify an existing DMCA AI Proof-of-Authorship certificate (e.g. 'PRF-20261213-A1B2C3D4' or 'PRF-IMG-...') and inspect its SHA-256 digest, RFC 3161 timestamp details, and download links. No API key required.",
		inputSchema: {
			type: "object",
			properties: {
				proof_id: {
					type: "string",
					description: "Proof ID (PRF-YYYYMMDD-XXXXXXXX or PRF-IMG-YYYYMMDD-XXXXXXXX).",
				},
			},
			required: ["proof_id"],
		},
		annotations: {
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
	},
	{
		name: "seal_image_copyright",
		description:
			"Losslessly embed Adobe XMP/IPTC/Dublin Core copyright metadata into a JPEG, PNG, or WebP image (via public image_url or image_base64), anchor an RFC 3161 timestamp on the original file digest, and return a public proof certificate plus download URL for the sealed image. Requires DMCAAI_API_KEY env var.",
		inputSchema: {
			type: "object",
			properties: {
				image_url: {
					type: "string",
					description: "Public HTTP/HTTPS URL of the image (max 4 MB; JPEG, PNG, or WebP).",
				},
				image_base64: {
					type: "string",
					description: "Alternative base64-encoded image bytes (max 4 MB).",
				},
				owner_name: {
					type: "string",
					description: "Copyright owner name to embed into XMP/IPTC metadata.",
				},
				domain: {
					type: "string",
					description: "Owner website domain (e.g. 'example.com').",
				},
				source_url: {
					type: "string",
					description: "Optional page URL where the image is published.",
				},
				license_url: {
					type: "string",
					description: "Optional copyright/license policy URL.",
				},
				copyright_notice: {
					type: "string",
					description: "Optional custom copyright notice text.",
				},
				filename: {
					type: "string",
					description: "Optional asset title/filename.",
				},
				include_tsa: {
					type: "boolean",
					default: true,
					description: "Anchor original image SHA-256 to an RFC 3161 TSA (default: true).",
				},
				return_base64: {
					type: "boolean",
					default: false,
					description: "Return base64 of the sealed image inline when <= 512 KB (default: false; use download_sealed_url).",
				},
			},
			required: ["owner_name", "domain"],
		},
		annotations: {
			readOnlyHint: false,
			destructiveHint: false,
			idempotentHint: false,
			openWorldHint: true,
		},
	},
	{
		name: "generate_copyright_policy",
		description:
			"Generate a complete Copyright & DMCA Policy page (HTML, Markdown, JSON-LD structured data, and DMCA AI verification badge snippet) ready to publish at /chinh-sach-ban-quyen/ or /dmca-copyright-policy/. Requires DMCAAI_API_KEY env var.",
		inputSchema: {
			type: "object",
			properties: {
				site_name: { type: "string", description: "Website or brand display name." },
				domain: { type: "string", description: "Domain name (e.g. 'example.com')." },
				contact_email: { type: "string", description: "Official email to receive copyright notices." },
				legal_entity: { type: "string", description: "Optional legal company / business household name." },
				tax_id: { type: "string", description: "Optional business registration / tax ID (MST)." },
				contact_phone: { type: "string", description: "Optional phone number." },
				address: { type: "string", description: "Optional business address." },
				lang: { type: "string", enum: ["vi", "en", "uk"], default: "vi", description: "Output language." },
				certificate_id: { type: "string", description: "Optional DMCA AI protection certificate ID." },
				proof_id: { type: "string", description: "Optional DMCA AI proof ID to link directly." },
				include_badge: { type: "boolean", default: true, description: "Include DMCA AI verification badge snippet." },
			},
			required: ["site_name", "domain", "contact_email"],
		},
		annotations: {
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
	},
];

function toolTextResult(text, isError = false) {
	return {
		content: [{ type: "text", text: redactSecrets(text) }],
		...(isError ? { isError: true } : {}),
	};
}

function formatApiError(res) {
	const errDetail =
		res.data?.error || (res.data?.raw ? "Unexpected non-JSON response from server" : JSON.stringify(res.data));
	if (res.data?.code === "TELEGRAM_VERIFICATION_REQUIRED") {
		return toolTextResult(
			`Telegram verification required (HTTP ${res.status}): ${errDetail}\nNext step: Sign in at https://dmcaai.com/dashboard/?tab=mcp, complete 1-click verification with @dmcaaibot on Telegram, then retry.`,
			true
		);
	}
	return toolTextResult(`API error (HTTP ${res.status}): ${errDetail}`, true);
}

function requireApiKeyOrError() {
	const key = getApiKey();
	if (key) return { ok: true, key };
	return {
		ok: false,
		errorResult: toolTextResult(
			"DMCAAI_API_KEY is missing or malformed (expected `dmca_live_<32 hex chars>`). Sign in at https://dmcaai.com/dashboard/?tab=mcp, verify your account via Telegram (@dmcaaibot), generate a free API key, and set it in `env.DMCAAI_API_KEY`.",
			true
		),
	};
}

async function handleCheckDmcaUrls(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;
	const rawUrls = Array.isArray(args?.urls) ? args.urls : [];
	if (rawUrls.length === 0 || rawUrls.length > 20) {
		return toolTextResult("`urls` must be a non-empty array with at most 20 URLs.", true);
	}
	const urls = rawUrls.map(assertPublicTargetUrl);
	const hl = ALLOWED_HL.has(String(args?.hl || "")) ? String(args.hl) : "vi";

	const res = await fetchJson(`${baseUrl}/api/v1/check-dmca`, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Bearer ${auth.key}`,
		},
		body: JSON.stringify({ urls, hl }),
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	const results = Array.isArray(res.data.data) ? res.data.data : [];
	const flagged = results.filter((r) => r && (r.status === "DELETED" || r.status === "RISK"));
	const payload = { ...res.data };
	if (flagged.length > 0) {
		const deletedUrls = flagged.filter((r) => r.status === "DELETED").map((r) => r.url);
		const riskUrls = flagged.filter((r) => r.status === "RISK").map((r) => r.url);
		const primaryUrl = encodeURIComponent(flagged[0].url);
		payload.recommended_actions = {
			summary: `${deletedUrls.length} DMCA-removed (DELETED) and ${riskUrls.length} at-risk (RISK) URL(s) detected.`,
			mcp_order_option:
				"Ask the user for confirmation, then call `create_dmca_order` with `order_type: 'recovery'` and the affected URLs. No online payment is collected; settlement is arranged separately via Telegram (@dmcaai).",
			web_tools: {
				interactive_scan_report: `https://dmcaai.com/check-dmca/?url=${primaryUrl}&autoscan=1&utm_source=mcp`,
				counter_notice_generator: "https://dmcaai.com/tools/tao-don-khang-cao-dmca/?utm_source=mcp",
				managed_recovery_service: "https://dmcaai.com/en/dmca-recovery/?utm_source=mcp",
			},
		};
	} else {
		payload.web_report = "https://dmcaai.com/check-dmca/?utm_source=mcp";
	}
	return toolTextResult(JSON.stringify(payload, null, 2));
}

async function handleGetAccountStatus(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;
	const includeMonitors = args?.include_monitored_urls !== false ? "1" : "0";
	const res = await fetchJson(`${baseUrl}/api/v1/status?include_monitored=${includeMonitors}`, {
		method: "GET",
		headers: {
			Authorization: `Bearer ${auth.key}`,
		},
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleCreateDmcaOrder(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;

	const orderType = String(args?.order_type || "").trim().toLowerCase();
	if (!ALLOWED_ORDER_TYPES.has(orderType)) {
		return toolTextResult("`order_type` must be one of: recovery, takedown, protection, consultation.", true);
	}
	const rawUrls = Array.isArray(args?.urls) ? args.urls : [];
	if (rawUrls.length === 0 || rawUrls.length > 20) {
		return toolTextResult("`urls` must be a non-empty array with at most 20 HTTP/HTTPS URLs.", true);
	}
	const urls = rawUrls.map(assertPublicTargetUrl);

	const body = { order_type: orderType, urls };
	if (typeof args?.contact === "string" && args.contact.trim()) {
		body.contact = args.contact.trim().slice(0, 120);
	}
	if (typeof args?.notes === "string" && args.notes.trim()) {
		body.notes = args.notes.trim().slice(0, 1000);
	}
	if (args?.currency === "VND" || args?.currency === "USD") {
		body.currency = args.currency;
	}
	if (args?.lang === "vi" || args?.lang === "en" || args?.lang === "uk") {
		body.lang = args.lang;
	}

	const res = await fetchJson(`${baseUrl}/api/v1/orders`, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Bearer ${auth.key}`,
		},
		body: JSON.stringify(body),
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleGetOrderStatus(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;

	const qs = new URLSearchParams();
	if (typeof args?.order_id === "string" && args.order_id.trim()) {
		const orderId = args.order_id.trim();
		if (orderId.length > 64 || !/^[A-Za-z0-9_-]+$/.test(orderId)) {
			return toolTextResult("Invalid `order_id` format.", true);
		}
		qs.set("order_id", orderId);
	}
	if (Number.isInteger(args?.limit)) {
		qs.set("limit", String(Math.min(50, Math.max(1, args.limit))));
	}
	const queryStr = qs.toString();
	const res = await fetchJson(`${baseUrl}/api/v1/orders${queryStr ? `?${queryStr}` : ""}`, {
		method: "GET",
		headers: {
			Authorization: `Bearer ${auth.key}`,
		},
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleFetchDocs(args, baseUrl) {
	const rawPath = String(args?.path || "").trim();
	if (!rawPath) {
		return toolTextResult("Field `path` is required (e.g. '/en/api/' or '/llms.txt').", true);
	}
	let target;
	try {
		target = rawPath.startsWith("/") ? new URL(rawPath, baseUrl) : new URL(rawPath);
	} catch {
		return toolTextResult(`Invalid path or URL: ${rawPath}`, true);
	}
	const allowedHost = new URL(baseUrl).hostname.toLowerCase();
	const targetHost = target.hostname.toLowerCase();
	if (targetHost !== allowedHost && !ALLOWED_BASE_HOSTS.has(targetHost)) {
		return toolTextResult(`Blocked external host: ${targetHost}. Only dmcaai.com pages may be fetched.`, true);
	}

	const res = await fetch(target.href, {
		method: "GET",
		headers: {
			Accept: "text/markdown, text/plain;q=0.9, text/html;q=0.5",
			"User-Agent": `${SERVER_INFO.name}/${SERVER_INFO.version}`,
		},
		redirect: "follow",
		signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
	});
	// Verify post-redirect URL stayed on an allowed origin
	const finalHost = new URL(res.url).hostname.toLowerCase();
	if (finalHost !== allowedHost && !ALLOWED_BASE_HOSTS.has(finalHost)) {
		return toolTextResult(`Blocked redirect to external host: ${finalHost}`, true);
	}
	const body = await res.text();
	if (!res.ok) {
		return toolTextResult(`HTTP ${res.status} fetching ${target.pathname}`, true);
	}
	const maxChars = 48_000;
	const clipped = body.length > maxChars ? `${body.slice(0, maxChars)}\n\n...[truncated ${body.length - maxChars} chars]` : body;
	return toolTextResult(clipped);
}

async function handleStampCopyrightProof(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;
	const targetUrl = assertPublicTargetUrl(args?.url);
	const body = {
		url: targetUrl,
		include_tsa: args?.include_tsa !== false,
		include_wayback: args?.include_wayback === true,
	};
	if (typeof args?.owner_name === "string" && args.owner_name.trim()) {
		body.owner_name = args.owner_name.trim().slice(0, 160);
	}
	if (typeof args?.title === "string" && args.title.trim()) {
		body.title = args.title.trim().slice(0, 240);
	}
	if (typeof args?.raw_text === "string" && args.raw_text.trim()) {
		body.raw_text = args.raw_text.trim().slice(0, 500_000);
	}
	const res = await fetchJson(`${baseUrl}/api/v1/proof/stamp`, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Bearer ${auth.key}`,
		},
		body: JSON.stringify(body),
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleGetCopyrightProof(args, baseUrl) {
	const proofId = String(args?.proof_id || "").trim().toUpperCase();
	if (!/^PRF(?:-IMG)?-\d{8}-[A-F0-9]{8}$/i.test(proofId)) {
		return toolTextResult("Invalid `proof_id` format (expected PRF-YYYYMMDD-XXXXXXXX or PRF-IMG-YYYYMMDD-XXXXXXXX).", true);
	}
	const res = await fetchJson(`${baseUrl}/api/v1/proof/${encodeURIComponent(proofId)}`, {
		method: "GET",
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleSealImageCopyright(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;
	const ownerName = String(args?.owner_name || "").trim();
	const domain = String(args?.domain || "").trim();
	if (!ownerName || !domain) {
		return toolTextResult("Fields `owner_name` and `domain` are required.", true);
	}
	const body = {
		owner_name: ownerName.slice(0, 160),
		domain: domain.slice(0, 253),
		include_tsa: args?.include_tsa !== false,
		return_base64: args?.return_base64 === true,
	};
	if (typeof args?.image_url === "string" && args.image_url.trim()) {
		body.image_url = assertPublicTargetUrl(args.image_url);
	} else if (typeof args?.image_base64 === "string" && args.image_base64.trim()) {
		body.image_base64 = args.image_base64.trim();
	} else {
		return toolTextResult("Provide either `image_url` or `image_base64`.", true);
	}
	if (typeof args?.source_url === "string" && args.source_url.trim()) {
		body.source_url = assertPublicTargetUrl(args.source_url);
	}
	if (typeof args?.license_url === "string" && args.license_url.trim()) {
		body.license_url = assertPublicTargetUrl(args.license_url);
	}
	if (typeof args?.copyright_notice === "string" && args.copyright_notice.trim()) {
		body.copyright_notice = args.copyright_notice.trim().slice(0, 300);
	}
	if (typeof args?.filename === "string" && args.filename.trim()) {
		body.filename = args.filename.trim().slice(0, 160);
	}
	const res = await fetchJson(`${baseUrl}/api/v1/proof/seal-image`, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Bearer ${auth.key}`,
		},
		body: JSON.stringify(body),
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleGenerateCopyrightPolicy(args, baseUrl) {
	const auth = requireApiKeyOrError();
	if (!auth.ok) return auth.errorResult;
	const siteName = String(args?.site_name || "").trim();
	const domain = String(args?.domain || "").trim();
	const contactEmail = String(args?.contact_email || "").trim();
	if (!siteName || !domain || !contactEmail) {
		return toolTextResult("Fields `site_name`, `domain`, and `contact_email` are required.", true);
	}
	const body = {
		site_name: siteName.slice(0, 120),
		domain: domain.slice(0, 253),
		contact_email: contactEmail.slice(0, 254),
		lang: args?.lang === "en" || args?.lang === "uk" ? args.lang : "vi",
		include_badge: args?.include_badge !== false,
	};
	for (const field of ["legal_entity", "tax_id", "contact_phone", "address", "certificate_id", "proof_id"]) {
		if (typeof args?.[field] === "string" && args[field].trim()) {
			body[field] = args[field].trim();
		}
	}
	const res = await fetchJson(`${baseUrl}/api/v1/proof/policy`, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Bearer ${auth.key}`,
		},
		body: JSON.stringify(body),
	});
	if (!res.ok || !res.data?.success) {
		return formatApiError(res);
	}
	return toolTextResult(JSON.stringify(res.data, null, 2));
}

async function handleRequest(msg) {
	const { id, method, params } = msg || {};
	if (typeof method !== "string") {
		if (id !== undefined) writeError(id, -32600, "Invalid Request");
		return;
	}

	// JSON-RPC notifications have no id and expect no reply
	if (id === undefined || id === null) {
		return;
	}

	try {
		if (method === "initialize") {
			const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
			const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
				? requested
				: SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];
			return writeResult(id, {
				protocolVersion: negotiated,
				capabilities: {
					tools: { listChanged: false },
				},
				serverInfo: SERVER_INFO,
				instructions:
					"Use `get_account_status` to inspect your DMCA AI API quota and monitored URLs, `check_dmca_urls` to scan URLs for Google Index & Lumen §512(c) status, `stamp_copyright_proof` to capture SHA-256 + RFC 3161 timestamped proof at dmcaai.com/proof/<id>/, `get_copyright_proof` to verify a proof ID, `seal_image_copyright` to losslessly embed XMP/IPTC copyright metadata into images, `generate_copyright_policy` to generate a Copyright & DMCA policy page + JSON-LD, `create_dmca_order` / `get_order_status` for managed recovery/takedown orders, and `fetch_dmcaai_docs` to read dmcaai.com guides in Markdown.",
			});
		}

		if (method === "ping") {
			return writeResult(id, {});
		}

		if (method === "tools/list") {
			return writeResult(id, { tools: TOOLS });
		}

		if (method === "resources/list") {
			return writeResult(id, { resources: [] });
		}

		if (method === "prompts/list") {
			return writeResult(id, { prompts: [] });
		}

		if (method === "tools/call") {
			const toolName = params?.name;
			const args = params?.arguments || {};
			const baseUrl = resolveBaseUrl();
			let result;
			if (toolName === "check_dmca_urls") {
				result = await handleCheckDmcaUrls(args, baseUrl);
			} else if (toolName === "get_account_status") {
				result = await handleGetAccountStatus(args, baseUrl);
			} else if (toolName === "create_dmca_order") {
				result = await handleCreateDmcaOrder(args, baseUrl);
			} else if (toolName === "get_order_status") {
				result = await handleGetOrderStatus(args, baseUrl);
			} else if (toolName === "fetch_dmcaai_docs") {
				result = await handleFetchDocs(args, baseUrl);
			} else if (toolName === "stamp_copyright_proof") {
				result = await handleStampCopyrightProof(args, baseUrl);
			} else if (toolName === "get_copyright_proof") {
				result = await handleGetCopyrightProof(args, baseUrl);
			} else if (toolName === "seal_image_copyright") {
				result = await handleSealImageCopyright(args, baseUrl);
			} else if (toolName === "generate_copyright_policy") {
				result = await handleGenerateCopyrightPolicy(args, baseUrl);
			} else {
				return writeError(id, -32602, `Unknown tool: ${String(toolName)}`);
			}
			return writeResult(id, result);
		}

		return writeError(id, -32601, `Method not found: ${method}`);
	} catch (err) {
		const message = redactSecrets(err?.message || String(err));
		if (method === "tools/call") {
			return writeResult(id, toolTextResult(message, true));
		}
		return writeError(id, -32603, message);
	}
}

function writeResult(id, result) {
	process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
}

function writeError(id, code, message) {
	process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, error: { code, message: redactSecrets(message) } })}\n`);
}

const rl = readline.createInterface({
	input: process.stdin,
	crlfDelay: Infinity,
});

// Serialize message handling to preserve strict stdio frame order per line.
let queue = Promise.resolve();
rl.on("line", (line) => {
	const trimmed = line.trim();
	if (!trimmed) return;
	queue = queue.then(async () => {
		let parsed;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			writeError(null, -32700, "Parse error");
			return;
		}
		await handleRequest(parsed);
	});
});
