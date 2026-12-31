#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';

const root = resolve(import.meta.dirname);
const entryTs = join(root, 'src', 'main.ts');
const outBundle = join(root, 'dist', 'pack.mjs');
const outManifest = join(root, "plugins/korean_forensics.manifest.json");

mkdirSync(dirname(outBundle), { recursive: true });
mkdirSync(dirname(outManifest), { recursive: true });

await esbuild.build({
    entryPoints: [entryTs],
    bundle: true,
    format: 'esm',
    target: 'es2022',
    platform: 'browser',
    minify: true,
    legalComments: 'inline',
    outfile: outBundle,
});

const mod = await import(`${pathToFileURL(outBundle).href}?v=${Date.now()}`);
const def = mod.default;
if (!def || !def.identifier || !Array.isArray(def.plugins)) {
    throw new Error('src/main.ts must export default definePluginPack(...)');
}

const manifest = {
    ...def,
    plugins: def.plugins.map((p) => p.manifest),
};
writeFileSync(outManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

const bundleSha = createHash('sha256').update(readFileSync(outBundle)).digest('hex');
const manifestSha = createHash('sha256').update(readFileSync(outManifest)).digest('hex');
console.log(`Built ${def.identifier}@${def.version}`);
console.log(`  manifest: ${manifestSha} (plugins/korean_forensics.manifest.json)`);
console.log(`  bundle:   ${bundleSha} (dist/pack.mjs)`);
