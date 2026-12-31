/**
 * Official Muscat DFIR Plugin Pack: Korean Enterprise Forensics (`run.muscat.pluginpacks.korean_forensics`).
 * 100% Offline / Zero-Network — HWP/HWPX header binary template, Fasoo/MarkAny/SoftCamp DRM detection rules,
 * Korean PII/exfil Pipe Query presets, and `korean_exfil_auditor` sandboxed plugin.
 */

import { definePlugin, definePluginPack } from './sdk';

const koreanExfilAuditor = definePlugin({
    manifest: {
        identifier: 'run.muscat.plugins.korean_exfil_auditor',
        content_type: 'muscat:plugin',
        name: 'Korean HWP / DRM & Exfiltration Auditor',
        version: '1.0.0',
        description:
            'Inventories HWP/HWPX documents, Korean enterprise DRM-protected files (Fasoo/MarkAny/SoftCamp), and external emails containing sensitive Korean keywords or PII hits.',
        icon: 'file-text',
        triggers: {
            kinds: ['case', 'file', 'mail'],
            exts: ['hwp', 'hwpx', 'zip', 'alz', 'egg'],
        },
        params: {
            type: 'object',
            properties: {
                includeMail: {
                    type: 'boolean',
                    title: 'Correlate External Mail Messages',
                    description: 'Include external mail_messages with sensitive keywords or attachments.',
                    default: true,
                },
            },
        },
        scopes: {
            forensics: ['entries:read', 'query:read'],
            emit: ['emit:rows', 'emit:findings'],
        },
        lifecycle: {
            timeout_ms: 90_000,
            progress: 'determinate',
            controls: ['cancel', 'progress'],
        },
    },
    async run(ctx) {
        const includeMail = ctx.params.includeMail !== false;
        ctx.progress.set(15, 'Auditing HWP/HWPX & Korean archive artifacts…');

        const docRes = await ctx.query?.(
            'files | where ext in ("hwp", "hwpx", "alz", "egg") or drm_vendor != "" | head 500',
        );
        const docRows = docRes?.ok ? docRes.rows : [];

        for (const r of docRows) {
            await ctx.emit?.row?.('korean_docs', {
                category: r.drm_vendor ? 'enterprise_drm' : 'korean_document',
                name: String(r.name ?? ''),
                path: String(r.path ?? ''),
                ext: String(r.ext ?? ''),
                drm_vendor: String(r.drm_vendor ?? ''),
                size: Number(r.size ?? 0),
            });
        }

        let mailHits = 0;
        if (includeMail) {
            ctx.progress.set(60, 'Auditing external mail messages for confidential export keywords…');
            const mailRes = await ctx.query?.(
                'mail_messages | where subject contains "Confidential" or subject contains "기밀" or subject contains "도면" | head 200',
            );
            const mailRows = mailRes?.ok ? mailRes.rows : [];
            for (const m of mailRows) {
                mailHits++;
                await ctx.emit?.row?.('korean_docs', {
                    category: 'sensitive_mail',
                    name: String(m.subject ?? ''),
                    path: String(m.source_file ?? ''),
                    ext: 'mail',
                    drm_vendor: String(m.from_addr ?? ''),
                    size: Number(m.attachment_count ?? 0),
                });
            }
        }

        const total = docRows.length + mailHits;
        if (total > 0) {
            await ctx.emit?.finding?.({
                title: `Korean Enterprise Audit: ${docRows.length} HWP/DRM file(s) & ${mailHits} sensitive mail(s)`,
                severity: mailHits > 0 ? 'high' : 'medium',
                summary: `Offline Korean enterprise audit staged ${total} item(s) in plugin_korean_forensics_korean_docs for analyst review.`,
                mitre: ['T1005', 'T1048'],
                query: 'plugin_korean_forensics_korean_docs | head 100',
            });
        }
        ctx.progress.set(100, `Audited ${total} Korean enterprise artifact(s).`);
    },
});

export default definePluginPack({
    identifier: 'run.muscat.pluginpacks.korean_forensics',
    content_type: 'muscat:pluginpack',
    name: 'Korean Enterprise DFIR Pack',
    version: '1.0.0',
    summary: 'Offline Korean DFIR pack: HWP/HWPX header template, Fasoo/MarkAny/SoftCamp DRM detection rules, ALZ/EGG archive hunt presets, and exfiltration auditor.',
    description: `# Korean Enterprise DFIR Pack

An **offline-only (zero-network)** DFIR pack tailored for Korean corporate incident response and insider-threat investigations.

## Included Capabilities

- **Sandboxed Plugin (\`korean_exfil_auditor\`)**: Audits HWP/HWPX documents, Korean DRM containers (Fasoo, MarkAny, SoftCamp), ALZ/EGG archives, and sensitive external emails into \`plugin_korean_forensics_korean_docs\`.
- **Binary Template**: Hangul Word Processor (\`HWP 5.0 OLE2 / FileHeader\`) magic & flag inspector for Hex & Plot.
- **Detection Rules & Presets**: Enterprise DRM inventory, Korean archive staging (\`.alz\`/\`.egg\`), and sensitive external mail triage.
`,
    author: {
        name: 'MUSCAT',
        url: 'https://github.com/Muscat-forensics/pluginpack-korean-forensics',
    },
    license: 'Apache-2.0',
    icon: 'file-text',
    platforms: {
        primary: 'desktop',
        desktop: { runtime: 'sandbox-js', entry: 'dist/pack.mjs' },
        web: { runtime: 'sandbox-js', entry: 'dist/pack.mjs' },
    },
    contributions: {
        detectionRules: [
            {
                id: 'pipe_korean_drm_files',
                name: 'Korean Enterprise DRM Protected Files (Fasoo/MarkAny/SoftCamp)',
                severity: 'medium',
                mitre: ['T1005'],
                description: 'Identifies files wrapped in Korean enterprise DRM containers that may require analyst key decryption.',
                kind: 'pipe',
                query: 'encrypted_queue | where kind contains "DRM" or detail contains "Fasoo" or detail contains "MarkAny" or detail contains "SoftCamp" | head 200',
            },
            {
                id: 'pipe_korean_archive_staging',
                name: 'Korean Archive Staging (.alz / .egg)',
                severity: 'medium',
                mitre: ['T1560'],
                description: 'Detects ALZip (.alz/.egg) archives frequently used in Korean corporate environments for data staging.',
                kind: 'pipe',
                query: 'files | where ext in ("alz", "egg") | head 200',
            },
        ],
        yaraRules: [
            {
                id: 'yara_hwp_script_marker',
                name: 'HWP Embedded Script / EPS PostScript Marker',
                description: 'Matches HWP 5.0 signature combined with PostScript/OLE exploit markers.',
                tags: ['hwp', 'korean', 'exploit'],
                source: `rule Muscat_HWP_Script_Marker {
    meta:
        description = "HWP document with embedded PostScript or script markers"
    strings:
        $hwp = "HWP Document File" ascii
        $ps = "%!PS-Adobe-" ascii
        $js = "JScript" ascii nocase
    condition:
        $hwp and ($ps or $js)
}`,
            },
        ],
        binaryTemplates: [
            {
                id: 'hwp5_fileheader',
                name: 'HWP 5.0 FileHeader Stream (40B)',
                description: 'Parses Hangul Word Processor 5.0 FileHeader signature, version, and encryption flags.',
                minBytes: 40,
                fields: [
                    { name: 'Signature', offset: 0, size: 32, type: 'ascii', description: 'Expected "HWP Document File"' },
                    { name: 'Version', offset: 32, size: 4, type: 'u32le', description: 'HWP 5.x packed version (MM.nn.PP.rr)' },
                    { name: 'PropertiesFlags', offset: 36, size: 4, type: 'hex', description: 'Bit 0=Compressed, Bit 1=Encrypted, Bit 2=Distribution, Bit 3=DRM' },
                ],
            },
        ],
        queryPresets: [
            {
                id: 'kr_hwp_inventory',
                label: 'Korean DFIR: HWP / HWPX Document Inventory',
                category: 'Korean Forensics',
                description: 'Lists all indexed HWP and HWPX documents sorted by last modified time.',
                query: 'files | where ext in ("hwp", "hwpx") | sort -mtime_utc | head 200',
            },
        ],
    },
    plugins: [koreanExfilAuditor],
});
