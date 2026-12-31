#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const DENYLIST_ENV = "PUBLICATION_DENYLIST";
export const MAX_FILE_BYTES = 2_000_000;

export const SECRET_RULES = [
  { id: "private-key-block", re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { id: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/ },
  { id: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "stripe-secret-key", re: /\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b/ },
  {
    id: "generic-secret-assignment",
    re: /\b(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\b\s*[:=]\s*['"][^'"\s]{12,}['"]/i,
  },
];

export const PATH_RULES = [
  { id: "vault-file", re: /(^|\/)vault(\.example)?\.ya?ml$/i },
  { id: "password-file", re: /(^|\/)password(\.txt|\.md)?$/i },
  { id: "ssh-directory", re: /(^|\/)\.ssh(\/|$)/ },
  { id: "private-key-file", re: /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/ },
  { id: "env-file", re: /(^|\/)\.env(\.|$)/i },
  { id: "key-container", re: /\.(pem|key|p12|pfx)$/i },
  { id: "credentials-file", re: /(^|\/)(credentials|secrets)(\.|$)/i },
];

const HUNK_RE = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

export class GateConfigError extends Error {}

export function loadDenylist(env = process.env) {
  const raw = env[DENYLIST_ENV];
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new GateConfigError(`${DENYLIST_ENV} is not set or empty; failing closed`);
  }
  const entries = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"))
    .map((line) => line.toLowerCase());
  if (entries.length === 0) {
    throw new GateConfigError(`${DENYLIST_ENV} has no usable entries; failing closed`);
  }
  return entries;
}

function sanitizedEnv() {
  const env = { ...process.env };
  delete env[DENYLIST_ENV];
  return env;
}

function gitResult(root, args) {
  const result = spawnSync("git", ["-C", root, "-c", "core.quotePath=false", ...args], {
    env: sanitizedEnv(),
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new GateConfigError(`git ${args[0]} failed with exit code ${result.status ?? "unknown"}`);
  }
  return result.stdout;
}

function gitText(root, args) {
  return gitResult(root, args).toString("utf8");
}

function gitBuffer(root, args) {
  return gitResult(root, args);
}

function revParse(root, ref) {
  const value = gitText(root, ["rev-parse", "--verify", `${ref}^{commit}`]).trim();
  if (!/^[0-9a-f]{40,64}$/.test(value)) {
    throw new GateConfigError("cannot resolve proposed change ref");
  }
  return value;
}

function mergeBase(root, base, head) {
  const value = gitText(root, ["merge-base", base, head]).trim();
  if (!/^[0-9a-f]{40,64}$/.test(value)) {
    throw new GateConfigError("cannot determine proposed change base");
  }
  return value;
}

export function scanLine(location, line, denyEntries) {
  const findings = [];
  for (const rule of SECRET_RULES) {
    if (rule.re.test(line)) findings.push({ location, rule: rule.id });
  }
  const folded = line.toLowerCase();
  for (const entry of denyEntries) {
    if (folded.includes(entry)) {
      findings.push({ location, rule: "tenant-denylist" });
      break;
    }
  }
  return findings;
}

export function scanText(location, text, denyEntries) {
  const findings = [];
  const lines = text.split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    findings.push(...scanLine(`${location}:${index + 1}`, lines[index], denyEntries));
  }
  return findings;
}

function pathHasDenylist(path, denyEntries) {
  const folded = path.toLowerCase();
  return denyEntries.some((entry) => folded.includes(entry));
}

function safeLocation(path, denyEntries) {
  if (pathHasDenylist(path, denyEntries) || SECRET_RULES.some((rule) => rule.re.test(path))) {
    const digest = createHash("sha256").update(path, "utf8").digest("hex").slice(0, 16);
    return `path-sha256:${digest}`;
  }
  return path;
}

export function scanPath(path, denyEntries) {
  const findings = [];
  const location = safeLocation(path, denyEntries);
  for (const rule of SECRET_RULES) {
    if (rule.re.test(path)) findings.push({ location, rule: rule.id });
  }
  for (const rule of PATH_RULES) {
    if (rule.re.test(path)) findings.push({ location, rule: rule.id });
  }
  if (pathHasDenylist(path, denyEntries)) {
    findings.push({ location, rule: "tenant-denylist" });
  }
  return findings;
}

export function parseAddedLines(diffText) {
  const added = [];
  let currentPath = null;
  let inHunk = false;
  let newLine = 0;
  for (const raw of diffText.split("\n")) {
    if (raw.startsWith("diff --git ") || raw.startsWith("diff --cc ")) {
      currentPath = null;
      inHunk = false;
      continue;
    }
    if (!inHunk) {
      if (raw.startsWith("+++ ")) {
        const target = raw.slice(4).trim();
        if (target === "/dev/null") currentPath = null;
        else currentPath = target.startsWith("b/") ? target.slice(2) : target;
      } else if (raw.startsWith("--- ")) {
        continue;
      } else {
        const hunk = raw.match(HUNK_RE);
        if (hunk) {
          inHunk = true;
          newLine = Number(hunk[1]);
        }
      }
      continue;
    }
    if (raw.startsWith("@@")) {
      const hunk = raw.match(HUNK_RE);
      if (hunk) newLine = Number(hunk[1]);
      continue;
    }
    if (raw.startsWith("+")) {
      added.push({ path: currentPath, line: newLine, text: raw.slice(1) });
      newLine += 1;
    } else if (raw.startsWith(" ")) {
      newLine += 1;
    }
  }
  return added;
}

export function parseNameStatus(text) {
  const tokens = text.split("\0");
  const entries = [];
  let index = 0;
  while (index < tokens.length) {
    const status = tokens[index];
    index += 1;
    if (!status) continue;
    const code = status[0];
    if (code === "R" || code === "C") {
      if (index + 1 >= tokens.length) {
        throw new GateConfigError("malformed git name-status output");
      }
      index += 1;
      const newPath = tokens[index];
      index += 1;
      entries.push({ code, path: newPath });
    } else {
      if (index >= tokens.length) {
        throw new GateConfigError("malformed git name-status output");
      }
      const path = tokens[index];
      index += 1;
      entries.push({ code, path });
    }
  }
  return entries;
}

function scanTouchedFile(root, headSha, path, denyEntries, findings) {
  const location = safeLocation(path, denyEntries);
  findings.push(...scanPath(path, denyEntries));
  const listing = gitText(root, ["ls-tree", "-z", headSha, "--", path]);
  const entries = listing.split("\0").filter((entry) => entry.length > 0);
  if (entries.length !== 1) {
    throw new GateConfigError("cannot resolve touched file in proposed head");
  }
  const meta = entries[0].split("\t", 1)[0];
  const parts = meta.split(" ");
  if (parts.length !== 3) {
    throw new GateConfigError("cannot parse touched file metadata");
  }
  const [mode, objType, objHash] = parts;
  if (mode === "120000") {
    findings.push({ location, rule: "symlink" });
    return;
  }
  if (objType === "commit") {
    findings.push({ location, rule: "submodule" });
    return;
  }
  if (objType !== "blob") {
    findings.push({ location, rule: "unexpected-file-type" });
    return;
  }
  const blob = gitBuffer(root, ["cat-file", "blob", objHash]);
  if (blob.length > MAX_FILE_BYTES) {
    findings.push({ location, rule: "oversized-file" });
    return;
  }
  findings.push(...scanText(location, blob.toString("utf8"), denyEntries));
}

export function runGate({ root, base, head, env = process.env }) {
  const denyEntries = loadDenylist(env);
  const gitRoot = resolve(root);
  const baseSha = revParse(gitRoot, base);
  const headSha = revParse(gitRoot, head);
  const mb = mergeBase(gitRoot, baseSha, headSha);

  const findings = [];
  const commits = gitText(gitRoot, ["rev-list", "--reverse", "--no-merges", `${mb}..${headSha}`])
    .split("\n")
    .filter((entry) => entry.length > 0);
  for (const sha of commits) {
    const message = gitText(gitRoot, ["show", "-s", "--format=%B", sha]);
    findings.push(...scanText(`commit ${sha.slice(0, 12)}`, message, denyEntries));
    const diff = gitText(gitRoot, [
      "diff-tree",
      "--root",
      "-r",
      "-p",
      "-U0",
      "--no-color",
      "--no-ext-diff",
      "--no-textconv",
      "-m",
      "--no-commit-id",
      sha,
    ]);
    for (const entry of parseAddedLines(diff)) {
      if (entry.path) {
        const location = safeLocation(entry.path, denyEntries);
        findings.push(...scanLine(`${location}:${entry.line}`, entry.text, denyEntries));
      }
    }
  }

  const netDiff = gitText(gitRoot, [
    "diff",
    "-U0",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    mb,
    headSha,
  ]);
  for (const entry of parseAddedLines(netDiff)) {
    if (entry.path) {
      const location = safeLocation(entry.path, denyEntries);
      findings.push(...scanLine(`${location}:${entry.line}`, entry.text, denyEntries));
    }
  }

  const nameStatus = gitText(gitRoot, [
    "diff",
    "--name-status",
    "-z",
    "--find-renames=50%",
    "--no-ext-diff",
    "--no-textconv",
    mb,
    headSha,
  ]);
  const touched = parseNameStatus(nameStatus).filter((entry) => entry.code !== "D");
  for (const entry of touched) {
    scanTouchedFile(gitRoot, headSha, entry.path, denyEntries, findings);
  }

  const unique = new Map();
  for (const finding of findings) {
    unique.set(`${finding.location}\0${finding.rule}`, finding);
  }
  const ordered = [...unique.values()].sort((a, b) =>
    a.location.localeCompare(b.location) || a.rule.localeCompare(b.rule),
  );
  return { commits: commits.length, files: touched.length, findings: ordered };
}

function parseArgs(argv) {
  const args = { root: "." };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--root") args.root = argv[++index];
    else if (arg === "--base") args.base = argv[++index];
    else if (arg === "--head") args.head = argv[++index];
    else if (arg === "--help") args.help = true;
    else throw new GateConfigError(`unknown argument: ${arg}`);
  }
  if (args.help) return args;
  if (!args.base || !args.head) {
    throw new GateConfigError("--base and --head are required");
  }
  return args;
}

export function runCli(argv = process.argv.slice(2), env = process.env) {
  try {
    const args = parseArgs(argv);
    if (args.help) {
      process.stdout.write("Usage: node publication-gate.mjs --root DIR --base REF --head REF\n");
      return 0;
    }
    const result = runGate({ root: args.root, base: args.base, head: args.head, env });
    if (result.findings.length > 0) {
      process.stderr.write("publication_gate=fail\n");
      for (const finding of result.findings) {
        process.stderr.write(`::error::publication gate finding ${finding.location} (${finding.rule})\n`);
      }
      process.stderr.write(`publication_gate=fail findings=${result.findings.length}\n`);
      return 1;
    }
    process.stdout.write(`publication_gate=pass commits=${result.commits} files=${result.files}\n`);
    return 0;
  } catch (error) {
    if (error instanceof GateConfigError) {
      process.stderr.write(`publication_gate=fail configuration: ${error.message}\n`);
      return 2;
    }
    process.stderr.write("publication_gate=fail internal error\n");
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = runCli();
}
