#!/usr/bin/env node
import { createHash, generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { scanFiles } from "./scan-source.mjs";

const SCRIPT_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

export const TRACKED_KEY_SHA256 =
  "37f13c9dc614ae278201fe89850254f4c295742ee926daf022ea38be0bbb1cf2";
export const CHECKSUM_ORDER = ["tarball", "source", "bundle"];
export const PACKAGE_ENTRY_PATTERN =
  /^package\/(package\.json|README\.md|LICENSE|SECURITY\.md|CHANGELOG\.md|RELEASING\.md|dist\/bin\/[^/]+\.js|dist\/src\/[^/]+\.js|dist\/plugin\/[^/]+\.js|examples\/[^/]+\.json|docs\/opencode-integration\.md)$/;

export function shortShaOf(sourceSha) {
  if (!/^[0-9a-f]{40}$/.test(sourceSha)) {
    throw new Error(`source commit must be a full 40-character SHA: ${sourceSha}`);
  }
  return sourceSha.slice(0, 12);
}

export function assetNames(version, shortSha) {
  const tarball = `keycloak-mcp-helper-${version}.tgz`;
  return {
    tarball,
    bundle: `${tarball}.sigstore.json`,
    source: `keycloak-mcp-helper-source-${shortSha}.tar.gz`,
    checksums: "SHA256SUMS",
    notes: "RELEASE-NOTES.md",
    publicKey: "cosign-release.pub",
  };
}

export function expectedAssetNames(version, shortSha) {
  const names = assetNames(version, shortSha);
  return [
    names.tarball,
    names.bundle,
    names.source,
    names.checksums,
    names.notes,
    names.publicKey,
  ];
}

export function checksumEntryNames(version, shortSha) {
  const names = assetNames(version, shortSha);
  return [names.tarball, names.source, names.bundle];
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: options.encoding ?? "utf8",
    cwd: options.cwd,
    env: options.env ?? process.env,
    input: options.input,
    maxBuffer: options.maxBuffer ?? 64 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return result;
}

function mustRun(command, args, options = {}) {
  const result = run(command, args, options);
  if (result.status !== 0) {
    const stderr =
      typeof result.stderr === "string" ? result.stderr.trim() : String(result.stderr ?? "");
    throw new Error(`${command} ${args[0] ?? ""} failed (${result.status}): ${stderr.slice(0, 800)}`);
  }
  return result;
}

export function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function isSafeRelativePath(name) {
  if (typeof name !== "string" || name.length === 0) return false;
  if (name.startsWith("/") || name.includes("\\") || name.includes("\0")) return false;
  const trimmed = name.endsWith("/") ? name.slice(0, -1) : name;
  if (trimmed.length === 0) return false;
  const parts = trimmed.split("/");
  return !parts.some((part) => part === ".." || part === "." || part === "");
}

export function parseChecksumLines(text, expectedOrder) {
  if (typeof text !== "string") throw new Error("SHA256SUMS is unreadable");
  const lines = text.replace(/\n$/, "").split("\n");
  if (lines.length !== 3) {
    throw new Error(`SHA256SUMS must contain exactly three entries, found ${lines.length}`);
  }
  const entries = lines.map((line, index) => {
    const match = /^([0-9a-f]{64}) {2}([^\s]+)$/.exec(line);
    if (!match) throw new Error(`SHA256SUMS line ${index + 1} is malformed`);
    const [, digest, name] = match;
    if (!isSafeRelativePath(name)) throw new Error(`SHA256SUMS line ${index + 1} has an unsafe name`);
    return { digest, name };
  });
  const names = entries.map((entry) => entry.name);
  if (JSON.stringify(names) !== JSON.stringify(expectedOrder)) {
    throw new Error(
      `SHA256SUMS order must be ${expectedOrder.join(", ")}; found ${names.join(", ")}`,
    );
  }
  return entries;
}

export function verifyChecksums(directory, version, shortSha) {
  const names = assetNames(version, shortSha);
  const checksumPath = join(directory, names.checksums);
  if (!existsSync(checksumPath)) throw new Error(`missing checksum file: ${names.checksums}`);
  const entries = parseChecksumLines(
    readFileSync(checksumPath, "utf8"),
    checksumEntryNames(version, shortSha),
  );
  for (const entry of entries) {
    const filePath = join(directory, entry.name);
    if (!existsSync(filePath)) throw new Error(`missing checksummed file: ${entry.name}`);
    if (!statSync(filePath).isFile()) throw new Error(`checksummed path is not a file: ${entry.name}`);
    if (sha256File(filePath) !== entry.digest) {
      throw new Error(`checksum mismatch for ${entry.name}`);
    }
  }
  return entries;
}

export function writeChecksums(directory, version, shortSha) {
  const names = assetNames(version, shortSha);
  const order = checksumEntryNames(version, shortSha);
  for (const name of order) {
    const filePath = join(directory, name);
    if (!existsSync(filePath) || !statSync(filePath).isFile() || statSync(filePath).size === 0) {
      throw new Error(`cannot checksum missing or empty asset: ${name}`);
    }
  }
  const lines = order.map((name) => `${sha256File(join(directory, name))}  ${name}`);
  const content = `${lines.join("\n")}\n`;
  writeFileSync(join(directory, names.checksums), content, "utf8");
  return parseChecksumLines(content, order);
}

function readTarListing(archivePath) {
  const namesResult = mustRun("tar", ["-tzf", archivePath]);
  const verboseResult = mustRun("tar", ["-tvzf", archivePath]);
  const names = namesResult.stdout.split("\n").filter((line) => line.length > 0);
  const verbose = verboseResult.stdout.split("\n").filter((line) => line.length > 0);
  if (names.length !== verbose.length) throw new Error("tar listing outputs disagree");
  return names.map((name, index) => ({
    name,
    type: verbose[index][0],
  }));
}

export function inspectPackageTarball(tarballPath, version) {
  const listing = readTarListing(tarballPath);
  for (const entry of listing) {
    if (!isSafeRelativePath(entry.name)) {
      throw new Error(`package tarball contains unsafe path: ${entry.name}`);
    }
    if (entry.type !== "-") {
      throw new Error(`package tarball contains non-regular entry: ${entry.name}`);
    }
    if (!PACKAGE_ENTRY_PATTERN.test(entry.name)) {
      throw new Error(`package tarball contains unexpected entry: ${entry.name}`);
    }
  }
  const names = new Set(listing.map((entry) => entry.name));
  for (const required of [
    "package/package.json",
    "package/dist/bin/keycloak-mcp-bridge.js",
    "package/dist/src/config.js",
    "package/LICENSE",
  ]) {
    if (!names.has(required)) throw new Error(`package tarball is missing ${required}`);
  }
  const packageJsonText = mustRun("tar", ["-xOzf", tarballPath, "package/package.json"]).stdout;
  const packageJson = JSON.parse(packageJsonText);
  if (packageJson.name !== "keycloak-mcp-helper") {
    throw new Error(`package tarball name is not keycloak-mcp-helper: ${packageJson.name}`);
  }
  if (packageJson.version !== version) {
    throw new Error(
      `package tarball version ${packageJson.version} does not match release ${version}`,
    );
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "helper-package-scan-"));
  try {
    mustRun("tar", ["-xzf", tarballPath, "-C", tempRoot, "--strip-components=1"]);
    const files = listing.map((entry) => entry.name.replace(/^package\//, ""));
    const findings = scanFiles(tempRoot, files);
    if (findings.length > 0) {
      throw new Error(
        `package tarball failed source scan: ${findings
          .map((finding) => `${finding.path}(${finding.rule})`)
          .join(", ")}`,
      );
    }
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
  return { names: [...names].sort() };
}

const SOURCE_FORBIDDEN_SEGMENTS = new Set([
  ".git",
  "node_modules",
  "dist",
  "out",
  "evidence",
  "sandbox-hotfixes",
  "host-readiness",
]);

export function inspectSourceArchive(archivePath, { repoRoot, sourceSha, shortSha }) {
  const prefix = `keycloak-mcp-helper-source-${shortSha}`;
  const listing = readTarListing(archivePath);
  const files = [];
  for (const entry of listing) {
    if (!isSafeRelativePath(entry.name)) {
      throw new Error(`source archive contains unsafe path: ${entry.name}`);
    }
    if (!entry.name.startsWith(`${prefix}/`)) {
      throw new Error(`source archive entry is outside the single root prefix: ${entry.name}`);
    }
    if (entry.type === "d") continue;
    if (entry.type !== "-") {
      throw new Error(`source archive contains non-regular entry: ${entry.name}`);
    }
    const relativePath = entry.name.slice(prefix.length + 1);
    const segments = relativePath.split("/");
    if (segments.some((segment) => SOURCE_FORBIDDEN_SEGMENTS.has(segment))) {
      throw new Error(`source archive contains forbidden path: ${relativePath}`);
    }
    files.push(relativePath);
  }
  if (files.length === 0) throw new Error("source archive is empty");
  const tracked = mustRun("git", ["-C", repoRoot, "ls-tree", "-r", "--name-only", "-z", sourceSha])
    .stdout.split("\0")
    .filter((entry) => entry.length > 0)
    .sort();
  const archiveSorted = [...files].sort();
  if (JSON.stringify(tracked) !== JSON.stringify(archiveSorted)) {
    const missing = tracked.filter((entry) => !archiveSorted.includes(entry));
    const extra = archiveSorted.filter((entry) => !tracked.includes(entry));
    throw new Error(
      `source archive inventory differs from tracked tree (missing: ${missing.slice(0, 5).join(", ") || "none"}; extra: ${extra.slice(0, 5).join(", ") || "none"})`,
    );
  }
  if (!archiveSorted.includes("release/cosign.pub")) {
    throw new Error("source archive is missing tracked release/cosign.pub");
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "helper-source-scan-"));
  try {
    mustRun("tar", ["-xzf", archivePath, "-C", tempRoot]);
    const extractedRoot = join(tempRoot, prefix);
    const findings = scanFiles(extractedRoot, files);
    if (findings.length > 0) {
      throw new Error(
        `source archive failed source scan: ${findings
          .map((finding) => `${finding.path}(${finding.rule})`)
          .join(", ")}`,
      );
    }
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
  return { files: archiveSorted };
}

function packOnce(repoRoot, destination, expectedName) {
  rmSync(join(repoRoot, "dist"), { recursive: true, force: true });
  mkdirSync(destination, { recursive: true });
  mustRun("npm", ["pack", "--pack-destination", destination], {
    cwd: repoRoot,
    env: { ...process.env, npm_config_loglevel: "error" },
  });
  const tarballPath = join(destination, expectedName);
  if (!existsSync(tarballPath) || statSync(tarballPath).size === 0) {
    throw new Error(`npm pack did not produce ${expectedName}`);
  }
  return tarballPath;
}

export function verifyConsumerInstall(repoRoot, tarballPath) {
  const consumer = mkdtempSync(join(tmpdir(), "helper-consumer-"));
  try {
    writeFileSync(
      join(consumer, "package.json"),
      JSON.stringify({ name: "helper-consumer", private: true }, null, 2),
      "utf8",
    );
    mustRun(
      "npm",
      [
        "install",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--no-save",
        resolve(tarballPath),
      ],
      { cwd: consumer, env: { ...process.env, npm_config_loglevel: "error" } },
    );
    const env = { ...process.env };
    delete env.KEYCLOAK_MCP_CONFIG;
    const cli = join(consumer, "node_modules", ".bin", "keycloak-mcp-bridge");
    const result = run(cli, [], { cwd: consumer, env });
    const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
    if (result.status !== 1 || !output.includes("CONFIG_MISSING")) {
      throw new Error(
        `clean consumer CLI invocation did not fail closed with CONFIG_MISSING (status ${result.status})`,
      );
    }
  } finally {
    rmSync(consumer, { recursive: true, force: true });
  }
}

export function buildPackageTarball({ repoRoot, version, outDir }) {
  const names = assetNames(version, "000000000000");
  const tempA = mkdtempSync(join(tmpdir(), "helper-pack-a-"));
  const tempB = mkdtempSync(join(tmpdir(), "helper-pack-b-"));
  try {
    const tarballA = packOnce(repoRoot, tempA, names.tarball);
    const hashA = sha256File(tarballA);
    const tarballB = packOnce(repoRoot, tempB, names.tarball);
    const hashB = sha256File(tarballB);
    if (hashA !== hashB) {
      throw new Error(`npm pack is not reproducible: ${hashA} != ${hashB}`);
    }
    const destination = join(outDir, names.tarball);
    mkdirSync(outDir, { recursive: true });
    copyFileSync(tarballA, destination);
    inspectPackageTarball(destination, version);
    verifyConsumerInstall(repoRoot, destination);
    return { path: destination, sha256: hashA };
  } finally {
    rmSync(tempA, { recursive: true, force: true });
    rmSync(tempB, { recursive: true, force: true });
  }
}

export function buildSourceArchive({ repoRoot, sourceSha, shortSha, outDir }) {
  const prefix = `keycloak-mcp-helper-source-${shortSha}`;
  const tarResult = mustRun(
    "git",
    ["-C", repoRoot, "archive", "--format=tar", `--prefix=${prefix}/`, sourceSha],
    { encoding: "buffer" },
  );
  const gzipResult = mustRun("gzip", ["-n", "-9", "-c"], {
    encoding: "buffer",
    input: tarResult.stdout,
  });
  const first = gzipResult.stdout;
  const secondResult = mustRun("gzip", ["-n", "-9", "-c"], {
    encoding: "buffer",
    input: mustRun(
      "git",
      ["-C", repoRoot, "archive", "--format=tar", `--prefix=${prefix}/`, sourceSha],
      { encoding: "buffer" },
    ).stdout,
  });
  const second = secondResult.stdout;
  if (!Buffer.from(first).equals(Buffer.from(second))) {
    throw new Error("source archive is not byte-reproducible across two builds");
  }
  const destination = join(outDir, `${prefix}.tar.gz`);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(destination, first);
  inspectSourceArchive(destination, { repoRoot, sourceSha, shortSha });
  return {
    path: destination,
    sha256: createHash("sha256").update(first).digest("hex"),
  };
}

export function prepareReleaseArtifacts({ repoRoot, outDir, version, sourceSha, shortSha }) {
  const names = assetNames(version, shortSha);
  mkdirSync(outDir, { recursive: true });
  const tarball = buildPackageTarball({ repoRoot, version, outDir });
  const source = buildSourceArchive({ repoRoot, sourceSha, shortSha, outDir });
  const trackedKey = join(repoRoot, "release", "cosign.pub");
  if (!existsSync(trackedKey)) throw new Error("tracked release/cosign.pub is missing");
  const keyDigest = sha256File(trackedKey);
  if (keyDigest !== TRACKED_KEY_SHA256) {
    throw new Error(
      `tracked release/cosign.pub digest ${keyDigest} does not match the published key identity`,
    );
  }
  copyFileSync(trackedKey, join(outDir, names.publicKey));
  return { tarball, source, keyDigest };
}

export function validateDraftRelease(raw, { tag, sourceSha, expectedAssets = null }) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("release lookup did not return a release object");
  }
  if (raw.tag_name !== tag) {
    throw new Error(`draft release tag ${raw.tag_name} does not match ${tag}`);
  }
  if (raw.draft !== true) {
    throw new Error(`release ${tag} is not an unpublished draft`);
  }
  if (raw.prerelease === true) {
    throw new Error(`draft release ${tag} is marked prerelease`);
  }
  if (raw.target_commitish !== sourceSha) {
    throw new Error(
      `draft release target ${raw.target_commitish} does not match source commit ${sourceSha}`,
    );
  }
  const assets = Array.isArray(raw.assets) ? raw.assets : [];
  if (expectedAssets === null) {
    if (assets.length !== 0) {
      throw new Error(`draft release ${tag} already has ${assets.length} asset(s); refusing to overwrite`);
    }
  } else {
    const actualNames = assets.map((asset) => asset.name).sort();
    const expected = [...expectedAssets].sort();
    if (JSON.stringify(actualNames) !== JSON.stringify(expected)) {
      throw new Error(
        `draft release asset inventory mismatch: expected ${expected.join(", ")}; found ${actualNames.join(", ")}`,
      );
    }
    for (const asset of assets) {
      if (!(typeof asset.size === "number" && asset.size > 0)) {
        throw new Error(`draft asset ${asset.name} has no uploaded bytes`);
      }
      if (asset.state !== undefined && asset.state !== "uploaded") {
        throw new Error(`draft asset ${asset.name} is not in uploaded state`);
      }
    }
    if (typeof raw.body !== "string" || !raw.body.includes("## Release automation metadata")) {
      throw new Error("draft release body is missing release automation metadata");
    }
  }
  return {
    id: raw.id,
    url: raw.html_url ?? raw.url,
    body: typeof raw.body === "string" ? raw.body : "",
    assets,
  };
}

export function selectDraftRelease(releases, { tag, sourceSha, expectedAssets = null }) {
  if (!Array.isArray(releases)) throw new Error("release listing is not an array");
  const matching = releases.filter((release) => release && release.tag_name === tag);
  if (matching.length !== 1) {
    throw new Error(`expected exactly one release for tag ${tag}, found ${matching.length}`);
  }
  return validateDraftRelease(matching[0], { tag, sourceSha, expectedAssets });
}

export function renderReleaseNotes({
  baseBody,
  version,
  sourceSha,
  shortSha,
  nodeVersion,
  repo,
  tag,
  workflowRunUrl,
  attestationUrl,
  keyFingerprint,
  assetDigests,
}) {
  const names = assetNames(version, shortSha);
  const base = (baseBody ?? "").trim();
  const lines = [];
  if (base.length > 0) {
    lines.push(base);
  } else {
    lines.push(`# keycloak-mcp-helper ${version}`);
  }
  lines.push(
    "",
    "---",
    "",
    "## Release automation metadata",
    "",
    `- Package: \`keycloak-mcp-helper\` \`${version}\``,
    `- Source commit: \`${sourceSha}\` (\`${shortSha}\`)`,
    `- Runtime: Node.js \`${nodeVersion}\` (ESM; supports Node.js >= 24)`,
    "- Keycloak / Agentgateway compatibility: Profile-A contract as documented in `README.md` (pinned Keycloak 26.8.2 token behavior; synthetic Agentgateway 1.7.0 policy and transport coverage). Live integrated compatibility is qualified only on the separate disposable-host gate; hosted build evidence is not live-host compatibility evidence.",
    `- Verification key: \`release/cosign.pub\` (SHA-256 \`${keyFingerprint}\`)`,
    `- Signature bundle: \`${names.bundle}\` (key-based Cosign, no transparency log)`,
    `- Checksums: https://github.com/${repo}/releases/download/${tag}/${names.checksums}`,
    `- Signature bundle asset: https://github.com/${repo}/releases/download/${tag}/${names.bundle}`,
    `- Source archive asset: https://github.com/${repo}/releases/download/${tag}/${names.source}`,
    `- Build provenance attestation: ${attestationUrl || "(pending)"}`,
    `- Release workflow run: ${workflowRunUrl}`,
    "- Qualification status: Hosted checks verified tests, clean build and package, consumer install/invoke, reproducible artifact hashes, three-line checksums, tracked-key signature, build provenance, and authenticated draft readback. Remaining gates: independent review, disposable-host integrated qualification, and a fresh human publication approval. This draft is unpublished and no visibility change has occurred.",
    "",
    "### Verify the candidate tarball",
    "",
    "```sh",
    "sha256sum -c SHA256SUMS",
    `cosign verify-blob --key release/cosign.pub --bundle ${names.bundle} --insecure-ignore-tlog=true ${names.tarball}`,
    "```",
    "",
    "### Asset digests",
    "",
    "| Asset | SHA-256 |",
    "|---|---|",
  );
  const hasNotesDigest = Object.prototype.hasOwnProperty.call(assetDigests, names.notes);
  for (const [name, digest] of Object.entries(assetDigests)) {
    lines.push(`| \`${name}\` | \`${digest}\` |`);
  }
  lines.push(
    "",
    hasNotesDigest
      ? "_The `RELEASE-NOTES.md` row is the SHA-256 of the uploaded `RELEASE-NOTES.md` asset; the asset itself cannot contain its own digest, so the draft release body records it._"
      : "_The SHA-256 of this `RELEASE-NOTES.md` asset is recorded in the draft release body and the workflow readback log._",
    "",
  );
  return lines.join("\n");
}

export function verifyReleaseNotesDigests(body, directory, version, shortSha) {
  const names = expectedAssetNames(version, shortSha);
  for (const name of names) {
    const digest = sha256File(join(directory, name));
    const row = `| \`${name}\` | \`${digest}\` |`;
    if (!body.includes(row)) throw new Error(`release notes missing digest row for ${name}`);
  }
  return names.length;
}

export function writeReleaseNotes({
  outDir,
  draftBodyPath = null,
  baseBody,
  version,
  shortSha,
  sourceSha,
  nodeVersion,
  repo,
  tag,
  workflowRunUrl,
  attestationUrl,
  keyFingerprint,
}) {
  const names = assetNames(version, shortSha);
  const digestNames = [
    names.tarball,
    names.bundle,
    names.source,
    names.checksums,
    names.publicKey,
  ];
  const assetDigests = {};
  for (const name of digestNames) {
    const filePath = join(outDir, name);
    if (!existsSync(filePath)) throw new Error(`missing asset for release notes: ${name}`);
    assetDigests[name] = sha256File(filePath);
  }
  const common = {
    baseBody,
    version,
    sourceSha,
    shortSha,
    nodeVersion,
    repo,
    tag,
    workflowRunUrl,
    attestationUrl,
    keyFingerprint,
  };
  const content = renderReleaseNotes({ ...common, assetDigests });
  writeFileSync(join(outDir, names.notes), content, "utf8");
  assertExactAssets(outDir, version, shortSha);
  const notesDigest = sha256File(join(outDir, names.notes));
  const draftAssetDigests = {};
  for (const name of expectedAssetNames(version, shortSha)) {
    draftAssetDigests[name] = name === names.notes ? notesDigest : assetDigests[name];
  }
  const draftBody = renderReleaseNotes({ ...common, assetDigests: draftAssetDigests });
  if (draftBodyPath) {
    mkdirSync(dirname(draftBodyPath), { recursive: true });
    writeFileSync(draftBodyPath, draftBody, "utf8");
  }
  return { content, draftBody, notesDigest };
}

export function assertExactAssets(directory, version, shortSha) {
  if (!existsSync(directory) || !statSync(directory).isDirectory()) {
    throw new Error(`asset directory does not exist: ${directory}`);
  }
  const actual = readdirSync(directory).sort();
  const expected = [...expectedAssetNames(version, shortSha)].sort();
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(
      `asset directory mismatch: expected [${expected.join(", ")}]; found [${actual.join(", ")}]`,
    );
  }
  return expected;
}

export function assertReadbackMatches({ outDir, readbackDir, version, shortSha }) {
  const expected = assertExactAssets(outDir, version, shortSha);
  const actualReadback = assertExactAssets(readbackDir, version, shortSha);
  for (const name of expected) {
    const local = join(outDir, name);
    const downloaded = join(readbackDir, name);
    if (statSync(local).size !== statSync(downloaded).size) {
      throw new Error(`readback byte length differs for ${name}`);
    }
    if (sha256File(local) !== sha256File(downloaded)) {
      throw new Error(`readback checksum differs for ${name}`);
    }
  }
  return actualReadback;
}

export function ephemeralPublicKeyPem() {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return publicKey.export({ type: "spki", format: "pem" });
}

export function runCosignVerify({ cosign, key, bundle, blob }) {
  return run(cosign, [
    "verify-blob",
    "--key",
    key,
    "--bundle",
    bundle,
    "--insecure-ignore-tlog=true",
    blob,
  ]);
}

export function verifySignatureChecks({ cosign, outDir, repoRoot, version, shortSha }) {
  const names = assetNames(version, shortSha);
  const trackedKey = join(repoRoot, "release", "cosign.pub");
  const copiedKey = join(outDir, names.publicKey);
  if (!existsSync(trackedKey) || !existsSync(copiedKey)) {
    throw new Error("verification key missing from repository or assets");
  }
  const trackedBytes = readFileSync(trackedKey);
  const copiedBytes = readFileSync(copiedKey);
  if (!trackedBytes.equals(copiedBytes)) {
    throw new Error("cosign-release.pub is not a byte-for-byte copy of tracked release/cosign.pub");
  }
  if (createHash("sha256").update(trackedBytes).digest("hex") !== TRACKED_KEY_SHA256) {
    throw new Error("tracked release/cosign.pub does not match the recorded key identity");
  }
  const tarball = join(outDir, names.tarball);
  const bundle = join(outDir, names.bundle);
  const positive = runCosignVerify({ cosign, key: trackedKey, bundle, blob: tarball });
  if (positive.status !== 0) {
    throw new Error(`tracked-key signature verification failed: ${String(positive.stderr).slice(0, 500)}`);
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "helper-negative-"));
  try {
    const tampered = join(tempRoot, names.tarball);
    copyFileSync(tarball, tampered);
    appendFileSync(tampered, "tampered\n");
    const tamperResult = runCosignVerify({ cosign, key: trackedKey, bundle, blob: tampered });
    if (tamperResult.status === 0) {
      throw new Error("tampered tarball unexpectedly passed signature verification");
    }
    const wrongKey = join(tempRoot, "wrong-key.pub");
    writeFileSync(wrongKey, ephemeralPublicKeyPem(), "utf8");
    const wrongKeyResult = runCosignVerify({ cosign, key: wrongKey, bundle, blob: tarball });
    if (wrongKeyResult.status === 0) {
      throw new Error("signature bundle unexpectedly verified with a wrong key");
    }
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
  return createHash("sha256").update(trackedBytes).digest("hex");
}

export function verifyProvenance({ repo, files, signerWorkflow }) {
  for (const file of files) {
    const result = run("gh", [
      "attestation",
      "verify",
      file,
      "--repo",
      repo,
      "--signer-workflow",
      signerWorkflow,
    ]);
    if (result.status !== 0) {
      throw new Error(
        `provenance verification failed for ${file}: ${String(result.stderr || result.stdout).slice(0, 500)}`,
      );
    }
  }
}

export function verifyReleaseAssets({
  cosign,
  outDir,
  readbackDir = null,
  repoRoot,
  version,
  shortSha,
  repo,
  verifyProvenanceEnabled = true,
}) {
  const names = assetNames(version, shortSha);
  assertExactAssets(outDir, version, shortSha);
  verifyChecksums(outDir, version, shortSha);
  const keyFingerprint = verifySignatureChecks({ cosign, outDir, repoRoot, version, shortSha });
  if (typeof names.notes === "string") {
    const notes = readFileSync(join(outDir, names.notes), "utf8");
    for (const required of [
      "## Release automation metadata",
      "Source commit:",
      "Keycloak / Agentgateway compatibility:",
      "Qualification status:",
      "### Asset digests",
    ]) {
      if (!notes.includes(required)) throw new Error(`RELEASE-NOTES.md missing ${required}`);
    }
  }
  const provenanceFiles = [join(outDir, names.tarball), join(outDir, names.source)];
  if (readbackDir) {
    assertReadbackMatches({ outDir, readbackDir, version, shortSha });
    verifyChecksums(readbackDir, version, shortSha);
    const readbackTarball = join(readbackDir, names.tarball);
    const readbackBundle = join(readbackDir, names.bundle);
    const trackedKey = join(repoRoot, "release", "cosign.pub");
    const readbackVerify = runCosignVerify({
      cosign,
      key: trackedKey,
      bundle: readbackBundle,
      blob: readbackTarball,
    });
    if (readbackVerify.status !== 0) {
      throw new Error("readback tarball failed tracked-key signature verification");
    }
    provenanceFiles.push(readbackTarball, join(readbackDir, names.source));
  }
  if (verifyProvenanceEnabled) {
    const signerWorkflow = `${repo}/.github/workflows/release.yml`;
    verifyProvenance({ repo, files: provenanceFiles, signerWorkflow });
  }
  return { keyFingerprint, checkedProvenance: verifyProvenanceEnabled ? provenanceFiles.length : 0 };
}

function parseArgs(argv) {
  const command = argv[0];
  const options = {};
  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith("--")) throw new Error(`unknown argument: ${arg}`);
    const key = arg.slice(2);
    if (key === "skip-provenance") options[key] = true;
    else {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      options[key] = argv[++i];
    }
  }
  return { command, options };
}

function requireOption(options, key) {
  if (options[key] === undefined) throw new Error(`missing required option --${key}`);
  return options[key];
}

function main() {
  const { command, options } = parseArgs(process.argv.slice(2));
  const repoRoot = resolve(options["repo-root"] ?? SCRIPT_ROOT);
  const outDir = options.out ? resolve(options.out) : undefined;

  if (command === "verify-package") {
    const version = requireOption(options, "version");
    const tempOut = mkdtempSync(join(tmpdir(), "helper-package-verify-"));
    try {
      const result = buildPackageTarball({ repoRoot, version, outDir: tempOut });
      process.stdout.write(`package check: reproducible sha256=${result.sha256}\n`);
    } finally {
      rmSync(tempOut, { recursive: true, force: true });
    }
    return;
  }

  if (command === "package") {
    const version = requireOption(options, "version");
    const sourceSha = requireOption(options, "source-sha");
    const shortSha = requireOption(options, "short-sha");
    if (shortShaOf(sourceSha) !== shortSha) throw new Error("short SHA does not match source SHA");
    prepareReleaseArtifacts({
      repoRoot,
      outDir: requireOption(options, "out"),
      version,
      sourceSha,
      shortSha,
    });
    process.stdout.write(`prepared package and deterministic source archive for ${shortSha}\n`);
    return;
  }

  if (command === "checksums") {
    const version = requireOption(options, "version");
    const shortSha = requireOption(options, "short-sha");
    writeChecksums(requireOption(options, "out"), version, shortSha);
    process.stdout.write("wrote three-line SHA256SUMS\n");
    return;
  }

  if (command === "notes") {
    const version = requireOption(options, "version");
    const shortSha = requireOption(options, "short-sha");
    const bodyPath = requireOption(options, "body");
    const baseBody = existsSync(bodyPath) ? readFileSync(bodyPath, "utf8") : "";
    const result = writeReleaseNotes({
      outDir: requireOption(options, "out"),
      draftBodyPath: options["draft-body-out"] ? resolve(options["draft-body-out"]) : null,
      baseBody,
      version,
      shortSha,
      sourceSha: requireOption(options, "source-sha"),
      nodeVersion: requireOption(options, "node-version"),
      repo: requireOption(options, "repo"),
      tag: requireOption(options, "tag"),
      workflowRunUrl: requireOption(options, "run-url"),
      attestationUrl: options["attestation-url"] ?? "",
      keyFingerprint: requireOption(options, "key-fingerprint"),
    });
    process.stdout.write(`wrote RELEASE-NOTES.md (asset digest ${result.notesDigest})\n`);
    return;
  }

  if (command === "check-draft") {
    const releases = JSON.parse(readFileSync(requireOption(options, "releases"), "utf8"));
    const tag = requireOption(options, "tag");
    const sourceSha = requireOption(options, "source-sha");
    const mode = requireOption(options, "mode");
    let expectedAssets = null;
    let version = null;
    let shortSha = null;
    if (mode === "filled") {
      version = requireOption(options, "version");
      shortSha = requireOption(options, "short-sha");
      expectedAssets = expectedAssetNames(version, shortSha);
    } else if (mode !== "empty") {
      throw new Error(`unknown draft mode: ${mode}`);
    }
    const release = selectDraftRelease(releases, { tag, sourceSha, expectedAssets });
    if (options["digest-dir"]) {
      if (mode !== "filled") throw new Error("--digest-dir requires --mode filled");
      const digestCount = verifyReleaseNotesDigests(
        release.body,
        resolve(options["digest-dir"]),
        version,
        shortSha,
      );
      process.stdout.write(`draft release notes include ${digestCount} asset digests\n`);
    }
    if (options["body-out"]) writeFileSync(options["body-out"], release.body, "utf8");
    process.stdout.write(`draft release verified: id=${release.id} mode=${mode}\n`);
    return;
  }

  if (command === "verify-assets") {
    const version = requireOption(options, "version");
    const shortSha = requireOption(options, "short-sha");
    const result = verifyReleaseAssets({
      cosign: options.cosign ?? "cosign",
      outDir: requireOption(options, "out"),
      readbackDir: options.readback ? resolve(options.readback) : null,
      repoRoot,
      version,
      shortSha,
      repo: requireOption(options, "repo"),
      verifyProvenanceEnabled: !options["skip-provenance"],
    });
    process.stdout.write(
      `release assets verified: key=${result.keyFingerprint} provenance_files=${result.checkedProvenance}\n`,
    );
    return;
  }

  throw new Error("usage: release-tools.mjs <verify-package|package|checksums|notes|check-draft|verify-assets> [options]");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
