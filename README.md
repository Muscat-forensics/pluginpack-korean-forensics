# Muscat Plugin Pack — Korean Enterprise Forensics

Offline-only (zero-network) DFIR plugin pack for HWP/HWPX documents, Korean enterprise DRM containers, and ALZ/EGG archive triage.

- **Identifier:** `run.muscat.pluginpacks.korean_forensics`
- **Content Type:** `muscat:pluginpack`
- **Manifest:** `plugins/korean_forensics.manifest.json`
- **Compiled Bundle:** `dist/pack.mjs`
- **Registry:** [Muscat-forensics/registry](https://github.com/Muscat-forensics/registry)
- **Documentation:** [Muscat Pack Documentation](https://muscat-forensics.github.io/documentation/)

## Install in Muscat

Open Muscat Desktop (with or without an active case), press **⌘⇧M** (or click **Packs** in the header), search for `run.muscat.pluginpacks.korean_forensics`, inspect the disclosed capability scopes, and install globally.

## Local Development & Reproducible Build

```bash
npm install
npm run typecheck
npm run build
```

Never edit `dist/pack.mjs` or `plugins/korean_forensics.manifest.json` by hand—always edit `src/main.ts` and run `npm run build`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
