import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { stripTypeScriptTypes } from "node:module";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const outRoot = join(root, "dist");
rmSync(outRoot, { recursive: true, force: true });

const sources = [];
for (const dir of ["bin", "src", "plugin"]) {
  for (const name of readdirSync(join(root, dir)).sort()) {
    if (name.endsWith(".ts")) sources.push(join(dir, name));
  }
}

for (const rel of sources) {
  const source = readFileSync(join(root, rel), "utf8");
  let js = stripTypeScriptTypes(source, { mode: "strip" });
  js = js.replace(/(from\s+["'])(\.{1,2}\/[^"']+?)\.ts(["'])/g, "$1$2.js$3");
  js = js.replace(/(import\s*\(\s*["'])(\.{1,2}\/[^"']+?)\.ts(["']\s*\))/g, "$1$2.js$3");
  const dest = join(outRoot, rel.replace(/\.ts$/, ".js"));
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, js, { mode: 0o644 });
  if (rel.startsWith("bin/")) chmodSync(dest, 0o755);
}

console.log(`built ${sources.length} files into ${relative(root, outRoot)}/`);
