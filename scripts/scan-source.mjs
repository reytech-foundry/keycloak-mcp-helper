#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

export const FORBIDDEN_PATH_RULES = [
  { id: "vault-file", re: /(^|\/)vault(\.example)?\.ya?ml$/i },
  { id: "password-file", re: /(^|\/)password(\.txt|\.md)?$/i },
  { id: "ssh-directory", re: /(^|\/)\.ssh(\/|$)/ },
  { id: "private-key-file", re: /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/ },
  { id: "host-sensitive-directory", re: /(^|\/)(sandbox-hotfixes|host-readiness)(\/|$)/ },
  { id: "internal-evidence-directory", re: /(^|\/)evidence(\/|$)/ },
  { id: "env-file", re: /(^|\/)\.env(\.|$)/ },
  { id: "key-container", re: /\.(pem|key|p12|pfx)$/i },
];

export const SECRET_CONTENT_RULES = [
  {
    id: "private-key-block",
    re: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[[\r\n]+(?:[A-Za-z0-9+/=]{32,}[[\r\n]+){1,}-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
  },
  {
    id: "openssh-private-key-block",
    re: /-----BEGIN OPENSSH PRIVATE KEY-----[[\r\n]+(?:[A-Za-z0-9+/=]{16,}[[\r\n]+){1,}-----END OPENSSH PRIVATE KEY-----/,
  },
  {
    id: "github-token",
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/,
  },
  { id: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
];

const SKIP_DIRECTORIES = new Set([".git", "node_modules", "dist", "out"]);

export function scanPath(filePath) {
  const findings = [];
  for (const rule of FORBIDDEN_PATH_RULES) {
    if (rule.re.test(filePath)) findings.push({ path: filePath, rule: rule.id });
  }
  return findings;
}

export function scanText(filePath, text) {
  const findings = scanPath(filePath);
  for (const rule of SECRET_CONTENT_RULES) {
    if (rule.re.test(text)) findings.push({ path: filePath, rule: rule.id });
  }
  return findings;
}

export function scanFiles(root, files) {
  const findings = [];
  for (const file of files) {
    const normalized = file.replaceAll("\\", "/");
    findings.push(...scanPath(normalized));
    const path = join(root, normalized);
    let stat;
    try {
      stat = lstatSync(path);
    } catch {
      findings.push({ path: normalized, rule: "missing-file" });
      continue;
    }
    if (stat.isSymbolicLink()) {
      findings.push({ path: normalized, rule: "symlink" });
      continue;
    }
    if (!stat.isFile()) continue;
    const text = readFileSync(path, "utf8");
    for (const rule of SECRET_CONTENT_RULES) {
      if (rule.re.test(text)) findings.push({ path: normalized, rule: rule.id });
    }
  }
  return findings;
}

export function listTrackedFiles(root) {
  try {
    const out = execFileSync("git", ["-C", root, "ls-files", "-z"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return out.split("\0").filter((entry) => entry.length > 0);
  } catch {
    const files = [];
    const walk = (dir) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          if (!SKIP_DIRECTORIES.has(entry.name)) walk(join(dir, entry.name));
        } else if (entry.isFile() || entry.isSymbolicLink()) {
          files.push(relative(root, join(dir, entry.name)).replaceAll("\\", "/"));
        }
      }
    };
    walk(root);
    return files.sort();
  }
}

export function scanRepository(root) {
  return scanFiles(root, listTrackedFiles(root));
}

function parseArgs(argv) {
  const args = { root: SCRIPT_ROOT };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--root") args.root = resolve(argv[++i]);
    else if (arg === "--help") args.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write("Usage: node scripts/scan-source.mjs [--root DIR]\n");
    return;
  }
  if (!existsSync(args.root)) throw new Error(`root does not exist: ${args.root}`);
  const files = listTrackedFiles(args.root);
  const findings = scanFiles(args.root, files);
  if (findings.length > 0) {
    for (const finding of findings) {
      process.stderr.write(`source scan finding: ${finding.path} (${finding.rule})\n`);
    }
    process.exit(1);
  }
  process.stdout.write(`source scan: ${files.length} files, 0 findings\n`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
