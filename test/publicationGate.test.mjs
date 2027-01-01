import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "publication-gate.mjs");
const TEST_OWNER = "example-org";
const TEST_REPOSITORY = `${TEST_OWNER}/public-example`;

function fakeGithubToken() {
  return ["ghp", "A".repeat(36)].join("_");
}

function fakePrivateKey() {
  return [
    "-----BEGIN " + "PRIVATE KEY-----",
    "A".repeat(64),
    "-----END " + "PRIVATE KEY-----",
  ].join("\n");
}

function inventedTenantEmail() {
  const local = "tenant-marker";
  const domain = ["mail", "nonexample"].join(".");
  return `${local}@${domain}`;
}

function inventedPrivateRepoUrl() {
  return ["https:", "", "github.com", TEST_OWNER, "private-repo-marker"].join("/");
}

function inventedInternalUrl() {
  const host = ["api", "tenant", "marker"].join(".");
  return ["https", "://", host, ".", "internal", "/v1"].join("");
}

function git(repo, args) {
  const result = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function makeRepo() {
  const repo = mkdtempSync(join(tmpdir(), "publication-gate-"));
  git(repo, ["init", "-q", "-b", "main"]);
  git(repo, ["config", "user.email", "author@example.test"]);
  git(repo, ["config", "user.name", "Example Author"]);
  return repo;
}

function commit(repo, message, files) {
  for (const [rel, content] of Object.entries(files)) {
    const path = join(repo, rel);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content, "utf8");
  }
  git(repo, ["add", "-A"]);
  git(repo, ["commit", "-q", "-m", message]);
  return git(repo, ["rev-parse", "HEAD"]);
}

function runGate(repo, base, head) {
  const env = { ...process.env };
  env.GITHUB_REPOSITORY = TEST_REPOSITORY;
  return spawnSync(process.execPath, [SCRIPT, "--root", repo, "--base", base, "--head", head], {
    encoding: "utf8",
    env,
  });
}

function output(result) {
  return `${result.stdout ?? ""}${result.stderr ?? ""}`;
}

test("publication gate passes a clean change without a secret and allows placeholders and issue IDs", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const head = commit(repo, "docs: add invented example (REYA-591)", {
      "docs/notes.md": [
        "Placeholder project: example-org",
        "Contact: operator@example.com",
        "Repo: https://github.com/example-org/public-example",
        "Issue REYA-591",
        "",
      ].join("\n"),
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 0, output(result));
    assert.match(output(result), /publication_gate=pass/);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails a proposed secret without echoing its value", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const token = fakeGithubToken();
    const key = fakePrivateKey();
    const head = commit(repo, "docs: add config", { "config.txt": `value = ${token}\n${key}\n` });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /github-token/);
    assert.match(text, /private-key-block/);
    assert.equal(text.includes(token), false);
    assert.equal(text.includes("A".repeat(64)), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails a tenant email without echoing its value", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const tenant = inventedTenantEmail();
    const head = commit(repo, "docs: add contact", {
      "docs/contact.md": `Contact ${tenant} for access.\n`,
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /tenant-email/);
    assert.equal(text.includes(tenant), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails a private repository URL without echoing its value", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const url = inventedPrivateRepoUrl();
    const head = commit(repo, "docs: add link", {
      "docs/notes.md": `See ${url} for details.\n`,
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /private-repo-url/);
    assert.equal(text.includes("private-repo-marker"), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails an internal hostname URL without echoing its value", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const url = inventedInternalUrl();
    const head = commit(repo, "docs: add endpoint", { "docs/notes.md": `Endpoint: ${url}\n` });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /internal-hostname/);
    assert.equal(text.includes("api.tenant.marker.internal"), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate allows the example inventory path and fails a real inventory path", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const head = commit(repo, "docs: add inventory placeholders", {
      "inventory.example.yml": "ansible_host: 203.0.113.10\n",
      "inventory.prod.yml": "ansible_host: 203.0.113.10\n",
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /inventory-file/);
    assert.match(text, /inventory\.prod\.yml/);
    assert.equal(text.includes("finding inventory.example.yml"), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails when an intermediate commit introduces a secret", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const token = fakeGithubToken();
    commit(repo, "docs: add token", { "leak.txt": `${token}\n` });
    const head = commit(repo, "docs: remove token", { "leak.txt": "clean placeholder\n" });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    assert.match(output(result), /github-token/);
    assert.equal(output(result).includes(token), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate does not scan existing history", () => {
  const repo = makeRepo();
  try {
    const token = fakeGithubToken();
    const tenant = inventedTenantEmail();
    const base = commit(repo, "chore: legacy", { "legacy.txt": `${token}\n${tenant}\n` });
    const head = commit(repo, "docs: clean addition", { "docs/notes.md": "clean placeholder\n" });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 0, output(result));
    assert.match(output(result), /publication_gate=pass/);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate scans the content of touched files", () => {
  const repo = makeRepo();
  try {
    const tenant = inventedTenantEmail();
    const base = commit(repo, "chore: base", { "notes.txt": `Old line: ${tenant}\n` });
    const head = commit(repo, "docs: append clean line", {
      "notes.txt": `Old line: ${tenant}\nNew line: clean\n`,
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    assert.match(output(result), /tenant-email/);
    assert.equal(output(result).includes(tenant), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate scans proposed commit messages", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const tenant = inventedTenantEmail();
    const head = commit(repo, `docs: mention ${tenant}`, { "docs/notes.md": "clean placeholder\n" });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    assert.match(output(result), /tenant-email/);
    assert.equal(output(result).includes(tenant), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate redacts tenant references in proposed paths", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const tenant = inventedTenantEmail();
    const head = commit(repo, "docs: add nested notes", {
      [`docs/${tenant}/notes.md`]: "clean placeholder\n",
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /tenant-email/);
    assert.match(text, /path-sha256:/);
    assert.equal(text.includes(tenant), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails on a secret in a proposed path without echoing it", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const token = fakeGithubToken();
    const head = commit(repo, "docs: add file with unusual name", {
      [`docs/${token}.txt`]: "clean placeholder\n",
    });
    const result = runGate(repo, base, head);
    assert.equal(result.status, 1, output(result));
    const text = output(result);
    assert.match(text, /github-token/);
    assert.match(text, /path-sha256:/);
    assert.equal(text.includes(token), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate fails closed when repository identity is missing", () => {
  const repo = makeRepo();
  try {
    const base = commit(repo, "chore: base", { "README.md": "# Example\n" });
    const head = commit(repo, "docs: clean", { "docs/notes.md": "clean placeholder\n" });
    const env = { ...process.env };
    delete env.GITHUB_REPOSITORY;
    const result = spawnSync(
      process.execPath,
      [SCRIPT, "--root", repo, "--base", base, "--head", head],
      { encoding: "utf8", env },
    );
    assert.equal(result.status, 2, output(result));
    assert.match(output(result), /GITHUB_REPOSITORY/);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("publication gate ignores already-merged base content through merge commits", () => {
  const repo = makeRepo();
  try {
    const root = commit(repo, "chore: base", { "README.md": "# Example\n" });
    git(repo, ["checkout", "-q", "-b", "feature"]);
    commit(repo, "docs: clean feature note", { "docs/notes.md": "clean placeholder\n" });
    git(repo, ["checkout", "-q", "main"]);
    const token = fakeGithubToken();
    const base = commit(repo, "chore: legacy base content", { "legacy.txt": `${token}\n` });
    git(repo, ["checkout", "-q", "feature"]);
    git(repo, ["merge", "--no-ff", "-m", "Merge main into feature", "main"]);
    const head = git(repo, ["rev-parse", "HEAD"]);
    assert.notEqual(root, base);
    const result = runGate(repo, base, head);
    assert.equal(result.status, 0, output(result));
    assert.match(output(result), /publication_gate=pass/);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});
