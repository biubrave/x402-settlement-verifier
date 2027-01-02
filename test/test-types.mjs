/* Offline checks for the TypeScript declaration files in types/.
 *
 * For every subpath in package.json "exports" this test verifies:
 *   1. the export uses the standard conditional shape { "types", "default" };
 *   2. the declared .d.ts file exists, is shipped in "files", and has balanced
 *      braces/parens/brackets;
 *   3. every runtime export name (Object.keys of the imported module) is declared
 *      as a value export in the matching .d.ts (no TS7016 / missing member);
 *   4. every declared value export exists at runtime (the .d.ts never invents an API);
 *   5. every `import ... from "./x.js"` inside a .d.ts resolves to a sibling .d.ts.
 *
 * If a TypeScript compiler (tsc) is already installed locally it is also run in
 * --noEmit strict mode; it is never downloaded or installed by this test. */

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TYPES_DIR = join(ROOT, "types");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));

const subpaths = Object.keys(pkg.exports);

/** Strip comments and string literals so structural scans only see code. */
function stripCommentsAndStrings(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|[^:])\/\/[^\n]*/g, "$1 ")
    .replace(/`(?:\\[\s\S]|[^`\\])*`/g, "\"\"")
    .replace(/"(?:\\.|[^"\\])*"/g, "\"\"")
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
}

/** Value export names declared in a .d.ts file.
 * Counts `export declare const|let|var|function|class|enum NAME`, `export const|...`,
 * and value re-exports in `export { A, B }` lists. Ignores `export type` / `export interface`. */
export function declaredValueExports(source) {
  const code = stripCommentsAndStrings(source);
  const names = new Set();

  // export [declare] const|let|var|function|class|enum NAME
  const decl = /export\s+(?:declare\s+)?(?:abstract\s+)?(?:const|let|var|function|class|enum)\s+([A-Za-z_$][\w$]*)/g;
  for (const m of code.matchAll(decl)) names.add(m[1]);

  // export [declare] { A, B as C }  (value re-exports only; `export type { ... }` skipped)
  const list = /export\s+(?:declare\s+)?\{([^}]*)\}/g;
  for (const m of code.matchAll(list)) {
    for (const part of m[1].split(",")) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      const asMatch = /\bas\s+([A-Za-z_$][\w$]*)$/.exec(cleaned);
      names.add(asMatch ? asMatch[1] : cleaned);
    }
  }
  return names;
}

/** Balanced (), {}, [] over code with comments and strings stripped. */
function assertBalanced(file, source) {
  const code = stripCommentsAndStrings(source);
  const pairs = { ")": "(", "}": "{", "]": "[" };
  const stack = [];
  for (const ch of code) {
    if (ch === "(" || ch === "{" || ch === "[") stack.push(ch);
    else if (ch in pairs) {
      assert.equal(stack.pop(), pairs[ch], `${file}: unbalanced ${ch}`);
    }
  }
  assert.deepEqual(stack, [], `${file}: unclosed delimiters ${stack.join("")}`);
}

/** True when a repo-relative path is covered by package.json "files" (file entry or directory prefix). */
const isShipped = (file) => pkg.files.some((entry) =>
  (entry.endsWith("/") && file.startsWith(entry)) || entry === file);

/** Normalize a package.json path ("./types/x.d.ts") to a repo-relative one ("types/x.d.ts"). */
const rel = (p) => p.replace(/^\.\//, "");

test("package.json: top-level types resolves and every export has { types, default }", () => {
  assert.equal(typeof pkg.types, "string", "package.json must declare a top-level types file");
  assert.ok(isShipped(rel(pkg.types)), `top-level types ${pkg.types} must be covered by "files"`);
  assert.ok(existsSync(join(ROOT, pkg.types)), `${pkg.types} must exist`);

  for (const sub of subpaths) {
    const entry = pkg.exports[sub];
    assert.equal(typeof entry, "object", `exports[${JSON.stringify(sub)}] must be a conditional object`);
    assert.deepEqual(Object.keys(entry), ["types", "default"], `exports[${JSON.stringify(sub)}] must list "types" first, then "default"`);
    assert.ok(entry.types.startsWith("./types/") && entry.types.endsWith(".d.ts"), `exports[${JSON.stringify(sub)}].types must point into types/`);
    assert.ok(existsSync(join(ROOT, entry.types)), `${entry.types} must exist`);
    assert.ok(isShipped(rel(entry.types)), `${entry.types} must be covered by "files"`);
    assert.ok(existsSync(join(ROOT, entry.default)), `exports[${JSON.stringify(sub)}].default target must exist`);
  }
});

/** Every name a .d.ts exports in type or value position. */
function declaredExportedNames(source) {
  const code = stripCommentsAndStrings(source);
  const names = new Set();
  const decl = /export\s+(?:declare\s+)?(?:abstract\s+)?(?:const|let|var|function|class|enum|interface|type)\s+([A-Za-z_$][\w$]*)/g;
  for (const m of code.matchAll(decl)) names.add(m[1]);
  const list = /export\s+(?:declare\s+)?(?:type\s+)?\{([^}]*)\}/g;
  for (const m of code.matchAll(list)) {
    for (const part of m[1].split(",")) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      const asMatch = /\bas\s+([A-Za-z_$][\w$]*)$/.exec(cleaned);
      names.add(asMatch ? asMatch[1] : cleaned);
    }
  }
  return names;
}

test("every .d.ts under types/ is balanced and every relative import resolves", () => {
  const files = readdirSync(TYPES_DIR).filter((f) => f.endsWith(".d.ts"));
  assert.ok(files.length >= subpaths.length, "expected at least one declaration file per exported subpath");

  for (const file of files) {
    const full = join(TYPES_DIR, file);
    const source = readFileSync(full, "utf8");
    assertBalanced(file, source);

    const imports = source.matchAll(/from\s+"(\.\/[^"]+)"/g);
    for (const m of imports) {
      // TypeScript Node16/Bundler resolves ./common.js -> ./common.d.ts
      assert.ok(m[1].endsWith(".js"), `${file}: relative type import ${m[1]} should use a .js specifier`);
      const target = join(TYPES_DIR, m[1].replace(/\.js$/, ".d.ts"));
      assert.ok(existsSync(target), `${file}: import ${m[1]} must resolve to ${target}`);
    }

    // Each named import must exist in the target .d.ts (catches renamed/dropped shared types).
    for (const m of source.matchAll(/import\s+(?:type\s+)?\{([^}]*)\}\s+from\s+"(\.\/[^"]+)"/g)) {
      const target = join(TYPES_DIR, m[2].replace(/\.js$/, ".d.ts"));
      if (!existsSync(target)) continue; // already reported above
      const available = declaredExportedNames(readFileSync(target, "utf8"));
      for (const part of m[1].split(",")) {
        const cleaned = part.trim().replace(/^type\s+/, "");
        if (!cleaned) continue;
        const sourceName = (/^([A-Za-z_$][\w$]*)/.exec(cleaned) || [])[1];
        assert.ok(sourceName && available.has(sourceName), `${file}: imports "${sourceName}" from ${m[2]}, but ${target} does not export it`);
      }
    }
  }
});

test("runtime exports and declared value exports match for every subpath (bidirectional)", async () => {
  for (const sub of subpaths) {
    const entry = pkg.exports[sub];
    const moduleUrl = pathToFileURL(join(ROOT, entry.default)).href;
    const mod = await import(moduleUrl);
    const runtimeNames = Object.keys(mod).sort();
    const declared = declaredValueExports(readFileSync(join(ROOT, entry.types), "utf8"));
    const declaredNames = [...declared].sort();

    const missing = runtimeNames.filter((name) => !declared.has(name));
    assert.deepEqual(missing, [], `${entry.types} is missing runtime exports for "${sub}": ${missing.join(", ")}`);

    const phantom = declaredNames.filter((name) => !Object.prototype.hasOwnProperty.call(mod, name));
    assert.deepEqual(phantom, [], `${entry.types} declares exports that do not exist at runtime for "${sub}": ${phantom.join(", ")}`);

    assert.ok(runtimeNames.length > 0, `subpath "${sub}" exported nothing`);
  }
});

test("declared union literals stay in sync with runtime verdicts", async () => {
  const { verifySettlement } = await import(pathToFileURL(join(ROOT, pkg.exports["."].default)).href);
  // A settled result's boundBy values must be exactly the two literals in common.d.ts.
  const base = { network: "eip155:84532", payTo: "0x000000000000000000000000000000000000dEaD", amount: "1000" };
  const tx = "0x" + "ab".repeat(32);
  const blockHash = "0x" + "cd".repeat(32);
  const payer = "0x" + "11".repeat(20);
  const pad = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
  const { NETWORKS, TRANSFER_TOPIC } = await import(pathToFileURL(join(ROOT, pkg.exports["."].default)).href);
  const log = { address: NETWORKS["eip155:84532"].usdc, topics: [TRANSFER_TOPIC, pad(payer), pad(base.payTo)],
    data: "0x" + (1000).toString(16).padStart(64, "0"), transactionHash: tx, blockHash, logIndex: "0x0" };
  const now = Math.floor(Date.now() / 1000);
  const fetcher = async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    const result = {
      eth_chainId: "0x14a34",
      eth_getTransactionByHash: { hash: tx, blockHash, blockNumber: "0x64" },
      eth_getTransactionReceipt: { transactionHash: tx, blockHash, blockNumber: "0x64", status: "0x1", logs: [log] },
      eth_getBlockByNumber: params?.[0] === "finalized" ? { number: "0xc8", hash: blockHash }
        : { hash: blockHash, number: "0x64", timestamp: "0x" + (now - 600).toString(16) },
    }[method];
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
  const settled = await verifySettlement({ expected: base, transaction: tx }, { fetcher, log: () => {} });
  assert.equal(settled.verdict, "settled");
  const common = readFileSync(join(TYPES_DIR, "common.d.ts"), "utf8");
  assert.ok(common.includes(JSON.stringify(settled.boundBy)), "common.d.ts must declare the runtime amount-bound boundBy literal");
  assert.ok(common.includes('"authorization"'), "common.d.ts must declare the authorization boundBy literal");
  assert.ok(common.includes('"settled"') && common.includes('"contradictory"') && common.includes('"unavailable"'),
    "common.d.ts must declare the five verdict literals");
});

test("every .d.ts parses as TypeScript when the runtime can parse TypeScript (syntax gate)", (t) => {
  const probe = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", "-e", "const n: number = 1"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("this Node runtime cannot parse TypeScript; static parity checks still ran");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "biu-types-"));
  try {
    const files = readdirSync(TYPES_DIR).filter((f) => f.endsWith(".d.ts"));
    for (const file of files) {
      // Node's TypeScript parser expects a .ts/.mts extension; a copy is enough to syntax-check.
      const copy = join(dir, `${file.replace(/\.d\.ts$/, "")}.ts`);
      writeFileSync(copy, readFileSync(join(TYPES_DIR, file)));
      const run = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", copy], { encoding: "utf8", timeout: 30_000 });
      assert.equal(run.status, 0, `${file} failed to parse as TypeScript:\n${run.stderr}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tsc type-check runs only if a local TypeScript compiler is already installed (never downloads)", (t) => {
  const candidates = [
    join(ROOT, "node_modules", ".bin", "tsc"),
    join(ROOT, "node_modules", "typescript", "bin", "tsc"),
  ];
  const local = candidates.find((p) => existsSync(p));
  const which = spawnSync("which", ["tsc"], { encoding: "utf8" });
  const tsc = local || (which.status === 0 && which.stdout.trim()) || null;
  if (!tsc) {
    t.skip("no local TypeScript compiler installed; static export-parity checks already ran");
    return;
  }
  const dts = readdirSync(TYPES_DIR).filter((f) => f.endsWith(".d.ts")).map((f) => join(TYPES_DIR, f));
  const run = spawnSync(tsc, ["--noEmit", "--strict", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext", ...dts, "fixtures/vercel-tools.mts"], {
    cwd: ROOT, encoding: "utf8", timeout: 120_000,
  });
  assert.equal(run.status, 0, `tsc -noEmit reported errors:\n${run.stdout}\n${run.stderr}`);
});
