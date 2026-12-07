#!/usr/bin/env node
/**
 * Synora DevSecOps Dependency & Exception Policy Gate
 * - Blocks ALL critical vulnerabilities (no waiver permitted).
 * - Blocks high vulnerabilities unless listed in .github/security/exceptions.yml with valid expiry_date.
 * - Reports moderate/low vulnerabilities and expires stale waivers.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ROOT_DIR = path.resolve(import.meta.dirname, "../..");
const EXCEPTIONS_FILE = path.join(ROOT_DIR, ".github/security/exceptions.yml");

function parseExceptionsYaml(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, "utf8");
  const entries = [];
  let current = null;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const itemMatch = trimmed.match(/^-\s+id:\s*["']?([^"']+)["']?$/);
    if (itemMatch) {
      if (current) entries.push(current);
      current = { id: itemMatch[1] };
      continue;
    }
    if (!current) continue;
    for (const field of ["package", "ecosystem", "severity", "owner", "expires_at", "status"]) {
      const m = trimmed.match(new RegExp(`^${field}:\\s*["']?([^"']+)["']?$`));
      if (m) current[field] = m[1];
    }
  }
  if (current) entries.push(current);
  return entries;
}

function runAudit(pkgDir, omitDev = false) {
  const args = ["--prefix", pkgDir, "audit", "--json"];
  if (omitDev) args.push("--omit=dev");
  try {
    const out = execFileSync("npm", args, { cwd: ROOT_DIR, encoding: "utf8" });
    return JSON.parse(out);
  } catch (err) {
    if (err && typeof err.stdout === "string" && err.stdout.trim()) {
      return JSON.parse(err.stdout);
    }
    throw err;
  }
}

function extractFindings(report) {
  const findings = [];
  const vulns = report?.vulnerabilities ?? {};
  for (const [pkg, info] of Object.entries(vulns)) {
    const vias = Array.isArray(info.via) ? info.via : [];
    const advisoryUrls = vias
      .filter((v) => v && typeof v === "object" && typeof v.url === "string")
      .map((v) => v.url);
    const ghsaIds = advisoryUrls
      .map((u) => u.match(/GHSA-[a-z0-9-]+/i)?.[0])
      .filter(Boolean);
    findings.push({
      package: pkg,
      severity: String(info.severity || "unknown").toLowerCase(),
      isDirect: Boolean(info.isDirect),
      ghsaIds,
      urls: advisoryUrls,
    });
  }
  return findings;
}

const exceptions = parseExceptionsYaml(EXCEPTIONS_FILE);
const todayIso = new Date().toISOString().slice(0, 10);
const activeWaivers = new Map();
const expiredWaivers = [];

for (const exc of exceptions) {
  if (!exc.expires_at || exc.expires_at < todayIso) {
    expiredWaivers.push(exc);
  } else {
    activeWaivers.set(exc.id.toUpperCase(), exc);
  }
}

const results = {};
let failed = false;
const failures = [];

for (const pkg of ["plugin", "server"]) {
  const allAudit = runAudit(pkg, false);
  const prodAudit = runAudit(pkg, true);
  const metaAll = allAudit?.metadata?.vulnerabilities ?? {};
  const metaProd = prodAudit?.metadata?.vulnerabilities ?? {};
  const findings = extractFindings(allAudit);

  for (const f of findings) {
    const matchedWaiver = f.ghsaIds.find((id) => activeWaivers.has(id.toUpperCase()));
    if (f.severity === "critical") {
      failed = true;
      failures.push(`[${pkg}] CRITICAL vulnerability in ${f.package} (${f.ghsaIds.join(", ") || "no GHSA"}) - never waivable.`);
    } else if (f.severity === "high" && !matchedWaiver) {
      failed = true;
      failures.push(`[${pkg}] Unwaived HIGH vulnerability in ${f.package} (${f.ghsaIds.join(", ") || "no GHSA"}).`);
    }
  }

  results[pkg] = {
    all: metaAll,
    prod: metaProd,
    findings,
  };
}

if (expiredWaivers.length > 0) {
  failed = true;
  for (const exp of expiredWaivers) {
    failures.push(`Expired security waiver: ${exp.id} (${exp.package}, expired ${exp.expires_at}, owner ${exp.owner || "unknown"}).`);
  }
}

const summaryLines = [
  "### Dependency Vulnerability Policy Gate",
  "",
  "| Package | Scope | Critical | High | Moderate | Low |",
  "|---|---|---:|---:|---:|---:|",
];

for (const pkg of ["plugin", "server"]) {
  const p = results[pkg].prod;
  const a = results[pkg].all;
  summaryLines.push(
    `| ${pkg} | Production (\`--omit=dev\`) | ${p.critical ?? 0} | ${p.high ?? 0} | ${p.moderate ?? 0} | ${p.low ?? 0} |`,
    `| ${pkg} | All (incl. dev) | ${a.critical ?? 0} | ${a.high ?? 0} | ${a.moderate ?? 0} | ${a.low ?? 0} |`,
  );
}

summaryLines.push("", `Active tracked exceptions: ${activeWaivers.size}`, `Expired exceptions: ${expiredWaivers.length}`);
if (failures.length > 0) {
  summaryLines.push("", "**Policy Failures:**", ...failures.map((x) => `- ${x}`));
}

const summaryText = summaryLines.join("\n");
console.log(summaryText);

if (process.env.GITHUB_STEP_SUMMARY) {
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summaryText}\n`);
}

if (failed) {
  process.exit(1);
}
