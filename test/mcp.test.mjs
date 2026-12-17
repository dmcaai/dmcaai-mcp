import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/dmcaai-mcp.mjs");
const TEST_KEY = "dmca_live_0123456789abcdef0123456789abcdef";

function runMcp(messages, envOverrides = {}) {
	return new Promise((resolve, reject) => {
		const proc = spawn(process.execPath, [BIN_PATH], {
			stdio: ["pipe", "pipe", "pipe"],
			env: {
				PATH: process.env.PATH || "",
				...envOverrides,
			},
		});
		let stdout = "";
		let stderr = "";
		proc.stdout.on("data", (d) => (stdout += d.toString()));
		proc.stderr.on("data", (d) => (stderr += d.toString()));
		proc.on("error", reject);

		proc.stdin.write(messages.map((m) => JSON.stringify(m)).join("\n") + "\n");
		proc.stdin.end();

		proc.on("close", (code) => {
			if (code !== 0) {
				return reject(new Error(`MCP exited with ${code}: ${stderr}`));
			}
			const responses = stdout
				.trim()
				.split("\n")
				.filter(Boolean)
				.map((line) => JSON.parse(line));
			resolve(responses);
		});
	});
}

test("initialize and tools/list expose all 9 DMCA AI MCP tools", async () => {
	const responses = await runMcp([
		{ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } },
		{ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
	]);
	assert.equal(responses.length, 2);
	assert.equal(responses[0].result.serverInfo.name, "dmcaai-mcp");
	assert.equal(responses[0].result.serverInfo.version, "1.2.0");

	const names = responses[1].result.tools.map((t) => t.name);
	for (const expected of [
		"check_dmca_urls",
		"get_account_status",
		"create_dmca_order",
		"get_order_status",
		"fetch_dmcaai_docs",
		"stamp_copyright_proof",
		"get_copyright_proof",
		"seal_image_copyright",
		"generate_copyright_policy",
	]) {
		assert.ok(names.includes(expected), `Missing tool: ${expected}`);
	}
});

test("missing DMCAAI_API_KEY instructs member to verify via @dmcaaibot", async () => {
	const responses = await runMcp([
		{
			jsonrpc: "2.0",
			id: 1,
			method: "tools/call",
			params: { name: "check_dmca_urls", arguments: { urls: ["https://example.com/"] } },
		},
		{
			jsonrpc: "2.0",
			id: 2,
			method: "tools/call",
			params: { name: "create_dmca_order", arguments: { order_type: "recovery", urls: ["https://example.com/"] } },
		},
		{
			jsonrpc: "2.0",
			id: 3,
			method: "tools/call",
			params: { name: "get_order_status", arguments: {} },
		},
	]);
	for (const r of responses) {
		assert.equal(r.result.isError, true);
		assert.match(r.result.content[0].text, /@dmcaaibot/);
		assert.match(r.result.content[0].text, /DMCAAI_API_KEY/);
	}
});

test("SSRF protection blocks private/loopback URLs and external docs hosts", async () => {
	const responses = await runMcp(
		[
			{
				jsonrpc: "2.0",
				id: 1,
				method: "tools/call",
				params: { name: "check_dmca_urls", arguments: { urls: ["http://127.0.0.1/secret"] } },
			},
			{
				jsonrpc: "2.0",
				id: 2,
				method: "tools/call",
				params: { name: "create_dmca_order", arguments: { order_type: "recovery", urls: ["http://169.254.169.254/latest"] } },
			},
			{
				jsonrpc: "2.0",
				id: 3,
				method: "tools/call",
				params: { name: "fetch_dmcaai_docs", arguments: { path: "https://evil.example.com/" } },
			},
			{
				jsonrpc: "2.0",
				id: 4,
				method: "tools/call",
				params: { name: "get_order_status", arguments: { order_id: "../bad" } },
			},
		],
		{ DMCAAI_API_KEY: TEST_KEY }
	);
	assert.equal(responses[0].result.isError, true);
	assert.match(responses[0].result.content[0].text, /Blocked private or local/i);
	assert.equal(responses[1].result.isError, true);
	assert.match(responses[1].result.content[0].text, /Blocked private/i);
	assert.equal(responses[2].result.isError, true);
	assert.match(responses[2].result.content[0].text, /Blocked external host/i);
	assert.equal(responses[3].result.isError, true);
	assert.match(responses[3].result.content[0].text, /Invalid `order_id`/i);
});

test("HTTP round-trip handles Telegram verification 403 and verified check/order/status flows", async () => {
	let verified = false;
	const server = http.createServer((req, res) => {
		const auth = req.headers.authorization || "";
		if (auth !== `Bearer ${TEST_KEY}`) {
			res.writeHead(401, { "Content-Type": "application/json" });
			res.end(JSON.stringify({ success: false, error: "Invalid API key" }));
			return;
		}
		if (!verified) {
			res.writeHead(403, { "Content-Type": "application/json" });
			res.end(
				JSON.stringify({
					success: false,
					code: "TELEGRAM_VERIFICATION_REQUIRED",
					error: "Telegram verification required via @dmcaaibot",
				})
			);
			return;
		}

		let raw = "";
		req.on("data", (chunk) => (raw += chunk));
		req.on("end", () => {
			if (req.method === "POST" && req.url === "/api/v1/check-dmca") {
				const body = JSON.parse(raw);
				res.writeHead(200, { "Content-Type": "application/json" });
				res.end(
					JSON.stringify({
						success: true,
						data: body.urls.map((u) => ({ url: u, status: "DELETED", lumen_notice_id: "999999" })),
						quota: { used: 1, daily_limit: 100, plan: "free" },
					})
				);
				return;
			}
			if (req.method === "POST" && req.url === "/api/v1/orders") {
				const body = JSON.parse(raw);
				res.writeHead(201, { "Content-Type": "application/json" });
				res.end(
					JSON.stringify({
						success: true,
						order_id: "APL-DEMO1234",
						order_type: body.order_type,
						status: "PENDING_PAYMENT",
						payment_required_now: false,
					})
				);
				return;
			}
			if (req.method === "GET" && req.url?.startsWith("/api/v1/orders")) {
				res.writeHead(200, { "Content-Type": "application/json" });
				res.end(
					JSON.stringify({
						success: true,
						order: { order_id: "APL-DEMO1234", status: "PENDING_PAYMENT", status_stage: "AWAITING_TELEGRAM_CONFIRMATION" },
					})
				);
				return;
			}
			res.writeHead(404, { "Content-Type": "application/json" });
			res.end(JSON.stringify({ success: false, error: "Not found" }));
		});
	});

	await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
	const addr = server.address();
	const baseUrl = `http://127.0.0.1:${addr.port}`;

	try {
		// Unverified account receives actionable @dmcaaibot prompt
		const unvResp = await runMcp(
			[
				{
					jsonrpc: "2.0",
					id: 1,
					method: "tools/call",
					params: { name: "check_dmca_urls", arguments: { urls: ["https://example.com/a/"] } },
				},
			],
			{ DMCAAI_API_KEY: TEST_KEY, DMCAAI_BASE_URL: baseUrl }
		);
		assert.equal(unvResp[0].result.isError, true);
		assert.match(unvResp[0].result.content[0].text, /Telegram verification required/i);
		assert.match(unvResp[0].result.content[0].text, /@dmcaaibot/);
		assert.doesNotMatch(unvResp[0].result.content[0].text, new RegExp(TEST_KEY));

		// Verified account succeeds across check -> order -> status
		verified = true;
		const okResp = await runMcp(
			[
				{
					jsonrpc: "2.0",
					id: 1,
					method: "tools/call",
					params: { name: "check_dmca_urls", arguments: { urls: ["https://example.com/a/"], hl: "en" } },
				},
				{
					jsonrpc: "2.0",
					id: 2,
					method: "tools/call",
					params: { name: "create_dmca_order", arguments: { order_type: "recovery", urls: ["https://example.com/a/"] } },
				},
				{
					jsonrpc: "2.0",
					id: 3,
					method: "tools/call",
					params: { name: "get_order_status", arguments: { order_id: "APL-DEMO1234" } },
				},
			],
			{ DMCAAI_API_KEY: TEST_KEY, DMCAAI_BASE_URL: baseUrl }
		);
		const checkData = JSON.parse(okResp[0].result.content[0].text);
		assert.equal(checkData.success, true);
		assert.equal(checkData.data[0].status, "DELETED");
		assert.ok(checkData.recommended_actions);

		const orderData = JSON.parse(okResp[1].result.content[0].text);
		assert.equal(orderData.order_id, "APL-DEMO1234");
		assert.equal(orderData.payment_required_now, false);

		const statusData = JSON.parse(okResp[2].result.content[0].text);
		assert.equal(statusData.order.order_id, "APL-DEMO1234");
		assert.equal(statusData.order.status_stage, "AWAITING_TELEGRAM_CONFIRMATION");
	} finally {
		server.close();
	}
});
