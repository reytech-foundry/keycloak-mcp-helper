import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assetNames,
  buildPackageTarball,
  buildSourceArchive,
  ephemeralPublicKeyPem,
  expectedAssetNames,
  parseChecksumLines,
  renderReleaseNotes,
  runCosignVerify,
  selectDraftRelease,
  sha256File,
  verifyChecksums,
  verifyReleaseNotesDigests,
  writeChecksums,
  writeReleaseNotes,
} from "../scripts/release-tools.mjs";
import { scanFiles } from "../scripts/scan-source.mjs";

function tempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeSyntheticRepo(root) {
  mkdirSync(join(root, "bin"), { recursive: true });
  mkdirSync(join(root, "scripts"), { recursive: true });
  mkdirSync(join(root, "docs"), { recursive: true });
  mkdirSync(join(root, "examples"), { recursive: true });
  mkdirSync(join(root, "release"), { recursive: true });
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify(
      {
        name: "keycloak-mcp-helper",
        version: "1.0.0",
        type: "module",
        bin: { "keycloak-mcp-bridge": "./dist/bin/keycloak-mcp-bridge.js" },
        files: [
          "dist/",
          "examples/",
          "docs/opencode-integration.md",
          "README.md",
          "LICENSE",
          "SECURITY.md",
          "CHANGELOG.md",
          "RELEASING.md",
        ],
        scripts: { build: "node scripts/build.mjs", prepack: "npm run build" },
      },
      null,
      2,
    ),
    "utf8",
  );
  writeFileSync(
    join(root, "scripts", "build.mjs"),
    `import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const root = process.cwd();
mkdirSync(join(root, "dist", "bin"), { recursive: true });
mkdirSync(join(root, "dist", "src"), { recursive: true });
const cli = join(root, "dist", "bin", "keycloak-mcp-bridge.js");
writeFileSync(cli, "#!/usr/bin/env node\\nprocess.stderr.write(JSON.stringify({ code: \\"CONFIG_MISSING\\" }) + \\"\\\\n\\");\\nprocess.exit(1);\\n");
chmodSync(cli, 0o755);
writeFileSync(join(root, "dist", "src", "config.js"), "export {};\\n");
`,
    "utf8",
  );
  writeFileSync(join(root, "bin", "keycloak-mcp-bridge.mjs"), "export {};\n", "utf8");
  writeFileSync(join(root, "README.md"), "# synthetic helper\n", "utf8");
  writeFileSync(join(root, "LICENSE"), "MIT\n", "utf8");
  writeFileSync(join(root, "SECURITY.md"), "# Security\n", "utf8");
  writeFileSync(join(root, "CHANGELOG.md"), "# Changelog\n", "utf8");
  writeFileSync(join(root, "RELEASING.md"), "# Releasing\n", "utf8");
  writeFileSync(join(root, "docs", "opencode-integration.md"), "# Integration\n", "utf8");
  writeFileSync(join(root, "examples", "example.json"), "{}\n", "utf8");
  copyFileSync(join(process.cwd(), "release", "cosign.pub"), join(root, "release", "cosign.pub"));
  const git = (args) => {
    const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  };
  git(["init", "-b", "main"]);
  git(["config", "user.email", "test@example.invalid"]);
  git(["config", "user.name", "Synthetic Test"]);
  git(["add", "."]);
  git(["commit", "-m", "chore: synthetic test repo"]);
  return git(["rev-parse", "HEAD"]);
}

test("three-line checksum layout enforces order, missing-file, and tamper failures", () => {
  const dir = tempDir("helper-checksums-");
  try {
    const names = assetNames("1.0.0", "abcdef012345");
    writeFileSync(join(dir, names.tarball), "tarball-bytes");
    writeFileSync(join(dir, names.source), "source-bytes");
    writeFileSync(join(dir, names.bundle), "bundle-bytes");
    const entries = writeChecksums(dir, "1.0.0", "abcdef012345");
    assert.deepEqual(
      entries.map((entry) => entry.name),
      [names.tarball, names.source, names.bundle],
    );
    const text = readFileSync(join(dir, "SHA256SUMS"), "utf8");
    assert.equal(text.trimEnd().split("\n").length, 3);
    verifyChecksums(dir, "1.0.0", "abcdef012345");

    assert.throws(
      () => parseChecksumLines(`${text}extra\n`, [names.tarball, names.source, names.bundle]),
      /exactly three/,
    );
    assert.throws(
      () => parseChecksumLines(text, [names.tarball, names.bundle, names.source]),
      /order must be/,
    );

    rmSync(join(dir, names.source));
    assert.throws(() => verifyChecksums(dir, "1.0.0", "abcdef012345"), /missing checksummed file/);
    writeFileSync(join(dir, names.source), "source-bytes");
    writeFileSync(join(dir, names.tarball), "tarball-bytes-tampered");
    assert.throws(() => verifyChecksums(dir, "1.0.0", "abcdef012345"), /checksum mismatch/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("draft release validation accepts only an unpublished draft targeting the source commit", () => {
  const sha = "a".repeat(40);
  const base = {
    id: 42,
    tag_name: "v1.0.0",
    draft: true,
    prerelease: false,
    target_commitish: sha,
    html_url: "https://example.invalid/release",
    body: "",
    assets: [],
  };
  const selected = selectDraftRelease([{ ...base, tag_name: "v0.9.0" }, base], {
    tag: "v1.0.0",
    sourceSha: sha,
  });
  assert.equal(selected.id, 42);
  assert.throws(
    () => selectDraftRelease([{ ...base, draft: false }], { tag: "v1.0.0", sourceSha: sha }),
    /not an unpublished draft/,
  );
  assert.throws(
    () =>
      selectDraftRelease([{ ...base, target_commitish: "b".repeat(40) }], {
        tag: "v1.0.0",
        sourceSha: sha,
      }),
    /does not match source commit/,
  );
  assert.throws(
    () =>
      selectDraftRelease([{ ...base, assets: [{ name: "existing", size: 1 }] }], {
        tag: "v1.0.0",
        sourceSha: sha,
      }),
    /refusing to overwrite/,
  );
  assert.throws(
    () => selectDraftRelease([base, base], { tag: "v1.0.0", sourceSha: sha }),
    /exactly one release/,
  );
});

test("release notes include commit, runtime, compatibility, links, and qualification", () => {
  const text = renderReleaseNotes({
    baseBody: "## [1.0.0]\n\n- initial release",
    version: "1.0.0",
    sourceSha: "c".repeat(40),
    shortSha: "cccccccccccc",
    nodeVersion: "v24.22.3",
    repo: "reytech-foundry/keycloak-mcp-helper",
    tag: "v1.0.0",
    workflowRunUrl: "https://example.invalid/run/1",
    attestationUrl: "https://example.invalid/attestation/1",
    keyFingerprint: "d".repeat(64),
    assetDigests: {
      "keycloak-mcp-helper-1.0.0.tgz": "e".repeat(64),
      "keycloak-mcp-helper-1.0.0.tgz.sigstore.json": "f".repeat(64),
    },
  });
  for (const expected of [
    "## [1.0.0]",
    "Source commit: `" + "c".repeat(40) + "`",
    "Runtime: Node.js `v24.22.3`",
    "Keycloak / Agentgateway compatibility:",
    "Build provenance attestation: https://example.invalid/attestation/1",
    "Qualification status:",
    "| `keycloak-mcp-helper-1.0.0.tgz` | `" + "e".repeat(64) + "` |",
  ]) {
    assert.ok(text.includes(expected), `missing ${expected}`);
  }
});

test("draft notes list all six asset digests while the notes asset records the other five", () => {
  const out = tempDir("helper-notes-out-");
  const draftDir = tempDir("helper-notes-draft-");
  try {
    const version = "1.0.0";
    const shortSha = "abcdef012345";
    const names = assetNames(version, shortSha);
    writeFileSync(join(out, names.tarball), "tarball-bytes");
    writeFileSync(join(out, names.bundle), "bundle-bytes");
    writeFileSync(join(out, names.source), "source-bytes");
    writeFileSync(join(out, names.checksums), "sums-bytes");
    writeFileSync(join(out, names.publicKey), "key-bytes");
    const draftBodyPath = join(draftDir, "draft-notes.md");
    const result = writeReleaseNotes({
      outDir: out,
      draftBodyPath,
      baseBody: "## [1.0.0]\n\n- initial release",
      version,
      shortSha,
      sourceSha: "a".repeat(40),
      nodeVersion: "v24.22.3",
      repo: "reytech-foundry/keycloak-mcp-helper",
      tag: "v1.0.0",
      workflowRunUrl: "https://example.invalid/run/1",
      attestationUrl: "https://example.invalid/attestation/1",
      keyFingerprint: "d".repeat(64),
    });
    const notesPath = join(out, names.notes);
    assert.equal(sha256File(notesPath), result.notesDigest);
    assert.ok(!result.content.includes(`| \`${names.notes}\` |`));
    assert.ok(result.draftBody.includes(`| \`${names.notes}\` | \`${result.notesDigest}\` |`));
    assert.equal(readFileSync(draftBodyPath, "utf8"), result.draftBody);
    assert.equal(verifyReleaseNotesDigests(result.draftBody, out, version, shortSha), 6);
    assert.throws(
      () => verifyReleaseNotesDigests(result.content, out, version, shortSha),
      /missing digest row for RELEASE-NOTES.md/,
    );
  } finally {
    rmSync(out, { recursive: true, force: true });
    rmSync(draftDir, { recursive: true, force: true });
  }
});

test("source archive and package tarball are deterministic and pass scans", () => {
  const repo = tempDir("helper-synthetic-repo-");
  const out = tempDir("helper-synthetic-out-");
  try {
    const sourceSha = writeSyntheticRepo(repo);
    const shortSha = sourceSha.slice(0, 12);
    const sourceA = buildSourceArchive({ repoRoot: repo, sourceSha, shortSha, outDir: join(out, "a") });
    const sourceB = buildSourceArchive({ repoRoot: repo, sourceSha, shortSha, outDir: join(out, "b") });
    assert.equal(sourceA.sha256, sourceB.sha256);
    assert.equal(sha256File(sourceA.path), sourceA.sha256);
    const pkgA = buildPackageTarball({ repoRoot: repo, version: "1.0.0", outDir: join(out, "a") });
    const pkgB = buildPackageTarball({ repoRoot: repo, version: "1.0.0", outDir: join(out, "b") });
    assert.equal(pkgA.sha256, pkgB.sha256);
    assert.deepEqual(expectedAssetNames("1.0.0", shortSha).length, 6);
  } finally {
    rmSync(repo, { recursive: true, force: true });
    rmSync(out, { recursive: true, force: true });
  }
});

test("source scan reports secret material and forbidden paths without echoing values", () => {
  const dir = tempDir("helper-scan-");
  try {
    const token = ["ghp", "A".repeat(36)].join("_");
    const privateKey = [
      "-----BEGIN " + "PRIVATE KEY-----",
      "A".repeat(64),
      "-----END " + "PRIVATE KEY-----",
    ].join("\n");
    writeFileSync(join(dir, "leak.txt"), `${token}\n${privateKey}\n`, "utf8");
    writeFileSync(join(dir, "clean.txt"), "nothing sensitive\n", "utf8");
    const findings = scanFiles(dir, ["leak.txt", "clean.txt"]);
    const rules = findings.map((finding) => finding.rule).sort();
    assert.deepEqual(rules, ["github-token", "private-key-block"]);
    assert.equal(JSON.stringify(findings).includes(token), false);
    const pathFindings = scanFiles(dir, ["vault.yml"]);
    assert.ok(pathFindings.some((finding) => finding.rule === "vault-file"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cosign positive verification plus tamper and wrong-key rejection", { skip: !process.env.COSIGN_BIN }, () => {
  const cosign = process.env.COSIGN_BIN;
  const dir = tempDir("helper-cosign-");
  try {
    const blob = join(dir, "artifact.tgz");
    writeFileSync(blob, "artifact-bytes\n", "utf8");
    const env = { ...process.env, COSIGN_PASSWORD: "synthetic-test-passphrase" };
    const generated = spawnSync(cosign, ["generate-key-pair"], { cwd: dir, env, encoding: "utf8" });
    assert.equal(generated.status, 0, generated.stderr);
    const signed = spawnSync(
      cosign,
      [
        "sign-blob",
        "--yes",
        "--key",
        join(dir, "cosign.key"),
        "--bundle",
        `${blob}.sigstore.json`,
        "--tlog-upload=false",
        blob,
      ],
      { cwd: dir, env, encoding: "utf8" },
    );
    assert.equal(signed.status, 0, signed.stderr);
    assert.equal(
      runCosignVerify({
        cosign,
        key: join(dir, "cosign.pub"),
        bundle: `${blob}.sigstore.json`,
        blob,
      }).status,
      0,
    );
    const tampered = join(dir, "tampered.tgz");
    writeFileSync(tampered, "artifact-bytes-tampered\n", "utf8");
    assert.notEqual(
      runCosignVerify({
        cosign,
        key: join(dir, "cosign.pub"),
        bundle: `${blob}.sigstore.json`,
        blob: tampered,
      }).status,
      0,
    );
    const wrongKey = join(dir, "wrong.pub");
    writeFileSync(wrongKey, ephemeralPublicKeyPem(), "utf8");
    assert.notEqual(
      runCosignVerify({
        cosign,
        key: wrongKey,
        bundle: `${blob}.sigstore.json`,
        blob,
      }).status,
      0,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
