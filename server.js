import express from "express";
import { paymentMiddleware } from "@x402/express";
import { x402ResourceServer, HTTPFacilitatorClient } from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";

const app = express();
app.use(express.json({ limit: "1mb" }));

const PORT = process.env.PORT || 3000;
const payTo = process.env.X402_PAY_TO;
const facilitatorUrl = process.env.FACILITATOR_URL || "https://x402.org/facilitator";
const network = process.env.NETWORK || "eip155:84532";
const publicUrl = process.env.PUBLIC_URL || `http://localhost:${PORT}`;
if (!payTo) throw new Error("Set X402_PAY_TO in .env");

const facilitatorClient = new HTTPFacilitatorClient({ url: facilitatorUrl });
const resourceServer = new x402ResourceServer(facilitatorClient)
  .register(network, new ExactEvmScheme());

app.use(paymentMiddleware({
  "POST /v1/gate/dependencies": {
    accepts: [{ scheme: "exact", price: "$0.03", network, payTo }],
    description: "Consolidated dependency safety verdict (SAFE/CAUTION/DANGER + score)."
  },
  "POST /v1/gate/snippet": {
    accepts: [{ scheme: "exact", price: "$0.05", network, payTo }],
    description: "Consolidated code snippet safety verdict (SAFE/CAUTION/DANGER + findings)."
  }
}, resourceServer));

app.get("/health", (req, res) => res.json({ ok: true, service: "agent-safety-gate", network }));
app.get("/v1/preview", (req, res) => res.json({
  service: "Agent Code Safety Gate",
  routes: {
    dependency_gate: "POST /v1/gate/dependencies — $0.03",
    snippet_gate: "POST /v1/gate/snippet — $0.05"
  },
  what_you_get: "One consolidated verdict (SAFE/CAUTION/DANGER) plus score and findings."
}));
app.get("/openapi.json", (req, res) => res.json({
  openapi: "3.1.0",
  info: { title: "Agent Code Safety Gate", version: "0.1.0", description: "Consolidated pre-deployment safety verdict for AI agent code." },
  servers: [{ url: publicUrl }],
  paths: {
    "/v1/gate/dependencies": {
      post: {
        summary: "Dependency safety verdict",
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.030000" }, protocols: [{ x402: {} }] },
        responses: { "402": { description: "Payment Required" }, "200": { description: "Verdict returned" } }
      }
    },
    "/v1/gate/snippet": {
      post: {
        summary: "Code snippet safety verdict",
        "x-payment-info": { price: { mode: "fixed", currency: "USD", amount: "0.050000" }, protocols: [{ x402: {} }] },
        responses: { "402": { description: "Payment Required" }, "200": { description: "Verdict returned" } }
      }
    }
  }
}));

app.get("/.well-known/x402", (req, res) => res.redirect("/openapi.json"));
app.get("/llms.txt", (req, res) => res.type("text").send("# Agent Code Safety Gate\n- POST /v1/gate/dependencies ($0.03)\n- POST /v1/gate/snippet ($0.05)\nFree preview: GET /v1/preview\n"));

async function queryOsv(pkg) {
  const r = await fetch("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: { name: pkg.name, ecosystem: pkg.ecosystem }, version: pkg.version })
  });
  if (!r.ok) throw new Error(`OSV error: ${r.status}`);
  return r.json();
}
function verdictFromVulns(vulns) {
  if (!vulns.length) return { verdict: "SAFE", score: 95 };
  const high = vulns.some(v => {
    const text = JSON.stringify([v.severity || [], v.database_specific || {}, v.summary || "", v.details || ""]).toLowerCase();
    return /high|critical|injection|execution|prototype pollution|overflow|bypass|xss|csrf|rce/.test(text);
  });
  return high ? { verdict: "DANGER", score: 20 } : { verdict: "CAUTION", score: 60 };
}

app.post("/v1/gate/dependencies", async (req, res) => {
  try {
    const { packages } = req.body;
    if (!Array.isArray(packages) || !packages.length) return res.status(400).json({ error: "packages array required" });
    const results = await Promise.all(packages.map(async (pkg) => {
      const data = await queryOsv(pkg);
      const vulns = data.vulns || [];
      return {
        package: `${pkg.name}@${pkg.version}`,
        vulnerabilities: vulns.map(v => ({ id: v.id, summary: v.summary, aliases: v.aliases || [] })),
        fixed_versions: vulns.flatMap(v => (v.affected || []).flatMap(a => (a.ranges || []).flatMap(r => (r.events || []).filter(e => e.fixed).map(e => e.fixed))))
      };
    }));
    const summary = verdictFromVulns(results.flatMap(r => r.vulnerabilities));
    res.json({ ...summary, packages_checked: packages.length, findings: results, checked_at: new Date().toISOString(), sources: ["osv.dev"] });
  } catch (err) {
    res.status(500).json({ error: "check failed", detail: err.message });
  }
});
const RULES = [
  { id: "eval", severity: "high", regex: /\beval\s*\(/i, message: "Dynamic eval() execution" },
  { id: "exec", severity: "high", regex: /\b(child_process|exec|execSync|spawnSync)\b/, message: "Shell/process execution" },
  { id: "secret", severity: "high", regex: /(api[_-]?key|secret|password|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]/i, message: "Possible hardcoded secret" },
  { id: "sql", severity: "high", regex: /(SELECT|INSERT|UPDATE|DELETE).*(\+|\$\{)/i, message: "Possible SQL injection" },
  { id: "innerhtml", severity: "medium", regex: /\.innerHTML\s*=/, message: "Direct innerHTML assignment (XSS risk)" },
  { id: "http", severity: "medium", regex: /http:\/\//i, message: "Insecure HTTP URL" }
];

app.post("/v1/gate/snippet", (req, res) => {
  const { code, language } = req.body || {};
  if (!code || typeof code !== "string") return res.status(400).json({ error: "code string required" });
  const findings = RULES.filter(r => r.regex.test(code)).map(r => ({ rule: r.id, severity: r.severity, message: r.message }));
  const high = findings.some(f => f.severity === "high");
  const verdict = high ? "DANGER" : findings.length ? "CAUTION" : "SAFE";
  res.json({ verdict, score: verdict === "DANGER" ? 20 : verdict === "CAUTION" ? 60 : 95, language: language || "unknown", findings, checked_at: new Date().toISOString(), sources: ["static-rules"] });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Agent Safety Gate running on http://localhost:${PORT}`);
  console.log(`Network: ${network}`);
  console.log(`PayTo: ${payTo}`);
});
