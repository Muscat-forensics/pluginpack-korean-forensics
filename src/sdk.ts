/**
 * Standalone Muscat Pack Authoring SDK (muscat-pack-sdk.ts)
 * Zero external runtime dependencies — official standalone SDK for Muscat Plugin Packs.
 * Copy directly into your Plugin Pack or Skill Pack repository.
 */

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export type ForensicReadScope =
    | 'entries:read'
    | 'bytes:read'
    | 'search:read'
    | 'decoders:read'
    | 'query:read';

export type ForensicEmitScope = 'emit:rows' | 'emit:findings' | 'emit:bookmarks';

export interface NetworkScopeRule {
    endpoint: string;
    methods: HttpMethod[];
    purpose?: string;
}

export interface ConfigurableNetworkScopeRule {
    config_key: string;
    methods: HttpMethod[];
    purpose?: string;
    schemes?: Array<'https' | 'http'>;
}

export interface PluginConfigField {
    key: string;
    label?: string;
    description?: string;
    type: 'string' | 'number' | 'boolean' | 'url' | 'enum';
    enum?: string[];
    secret?: boolean;
    optional?: boolean;
}

export interface PluginScopes {
    forensics?: ForensicReadScope[];
    emit?: ForensicEmitScope[];
    network?: NetworkScopeRule[];
    network_configurable?: ConfigurableNetworkScopeRule[];
    config?: PluginConfigField[];
}

export interface PluginTriggerSpec {
    kinds: Array<'case' | 'file' | 'artifact' | 'evtx' | 'mail'>;
    exts?: string[];
    sigs?: string[];
    artifactTypes?: string[];
}

export interface PluginParamProperty {
    type: 'string' | 'number' | 'integer' | 'boolean';
    title?: string;
    description?: string;
    default?: string | number | boolean;
    enum?: Array<string | number>;
    minimum?: number;
    maximum?: number;
}

export interface PluginParamsSchema {
    type: 'object';
    properties: Record<string, PluginParamProperty>;
    required?: string[];
}

export interface PluginLifecycleSpec {
    timeout_ms?: number;
    long_running?: boolean;
    progress?: 'none' | 'determinate' | 'indeterminate';
    controls?: Array<'cancel' | 'progress'>;
}

export interface PackPlatformRuntime {
    runtime: 'sandbox-js';
    entry: string;
}

export interface PackPlatformsSpec {
    primary?: 'desktop' | 'web';
    web?: PackPlatformRuntime;
    desktop?: PackPlatformRuntime;
}

export interface PluginMemberManifest {
    identifier: string;
    content_type: 'muscat:plugin';
    name: string;
    version: string;
    description: string;
    icon?: string;
    license?: string;
    platforms?: PackPlatformsSpec;
    triggers: PluginTriggerSpec;
    params?: PluginParamsSchema;
    scopes: PluginScopes;
    lifecycle?: PluginLifecycleSpec;
}

export interface PluginPackManifest {
    identifier: string;
    content_type: 'muscat:pluginpack';
    name: string;
    version: string;
    summary: string;
    description: string;
    author: { name: string; url?: string; contact?: string };
    license: string;
    icon?: string;
    thumbnail_url?: string;
    marketing_url?: string;
    platforms?: PackPlatformsSpec;
    contributions?: Record<string, unknown>;
    plugins: PluginMemberManifest[];
}

export interface SkillStarterVariable {
    key: string;
    label: string;
    placeholder?: string;
    required?: boolean;
    multiline?: boolean;
}

export interface SkillStarter {
    id: string;
    label: string;
    category: string;
    summary: string;
    prompt: string;
    variables?: SkillStarterVariable[];
}

export interface SkillPackSection {
    id: string;
    title?: string;
    summary: string;
    body: string;
}

export interface SkillPackManifest {
    identifier: string;
    content_type: 'muscat:skillpack';
    name: string;
    version: string;
    author: string;
    summary: string;
    description: string;
    license?: string;
    icon?: string;
    thumbnail_url?: string;
    applies_to: string[];
    triggers: string[];
    requires: string[];
    overview: string;
    sections: SkillPackSection[];
    starters?: SkillStarter[];
}

export interface MuscatPluginContext {
    readonly run: {
        readonly runId: string;
        readonly packId: string;
        readonly pluginId: string;
        readonly version: string;
    };
    readonly case: {
        readonly name: string;
        readonly timeZone: string;
        readonly evidences: ReadonlyArray<{ id: string; name: string; category: string }>;
    };
    readonly params: Readonly<Record<string, unknown>>;
    readonly input: Readonly<{
        targetFileId?: number;
        targetEvidenceId?: string;
        targetRecord?: Record<string, unknown>;
    }>;
    readonly progress: {
        set(percent: number, message: string): void;
        log(level: 'info' | 'warn' | 'error', message: string): void;
    };
    readonly entries?: {
        list?(filter?: Record<string, unknown>): Promise<Array<Record<string, unknown>>>;
        open?(ref: Record<string, unknown>): {
            read(offset?: number, length?: number): Promise<Uint8Array>;
            interpret(offset?: number): Promise<unknown>;
            applyTemplate(templateId: string, offset?: number): Promise<unknown>;
        };
    };
    readonly search?: {
        simultaneous(opts: Record<string, unknown>): Promise<unknown[]>;
        fts(query: string, limit?: number): Promise<unknown[]>;
        yara(evidenceId: string, ruleSource: string, fileId?: number): Promise<unknown[]>;
    };
    readonly decoders?: {
        sqliteSchema(fileId: number): Promise<unknown>;
        sqliteQuery(fileId: number, sql: string, maxRows?: number): Promise<unknown>;
        sqliteCarve(fileId: number): Promise<unknown>;
        leveldb(fileId: number): Promise<unknown>;
    };
    readonly query?: (pipeQuery: string) => Promise<{ ok: boolean; rows: Array<Record<string, unknown>>; error?: string }>;
    readonly emit?: {
        row?(tableName: string, row: Record<string, unknown>, ref?: Record<string, unknown>): Promise<void>;
        timeline?(ev: {
            tsUtc: number;
            category: string;
            summary: string;
            ref: Record<string, unknown>;
            detail?: Record<string, unknown>;
        }): Promise<void>;
        graphEdge?(
            from: Record<string, unknown>,
            to: Record<string, unknown>,
            relation: string,
            ref: Record<string, unknown>,
        ): Promise<void>;
        bookmark?(ref: Record<string, unknown>, opts: { folder?: string; label: string; note?: string; tags?: string[] }): Promise<void>;
        finding?(draft: {
            title: string;
            severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
            summary: string;
            mitre?: string[];
            refs?: Array<Record<string, unknown>>;
            entities?: Array<Record<string, unknown>>;
            query?: string;
        }): Promise<void>;
        mark?(ref: Record<string, unknown>, verdict: string, tags: string[], note: string): Promise<void>;
        watchlist?(kind: string, value: string, disposition: string, note?: string): Promise<void>;
    };
    readonly net?: {
        fetch(
            url: string,
            init?: { method?: HttpMethod; headers?: Record<string, string>; body?: string; timeoutMs?: number },
        ): Promise<{ status: number; ok: boolean; headers: Record<string, string>; text: string }>;
    };
    readonly config?: Readonly<Record<string, string | number | boolean>>;
}

export interface DefinedPlugin {
    manifest: PluginMemberManifest;
    run(ctx: MuscatPluginContext): Promise<void>;
}

export interface DefinedPluginPack extends Omit<PluginPackManifest, 'plugins'> {
    plugins: DefinedPlugin[];
}

export function definePlugin(def: DefinedPlugin): DefinedPlugin {
    return def;
}

export function definePluginPack(pack: DefinedPluginPack): DefinedPluginPack {
    return pack;
}

export function defineSkillPack(pack: SkillPackManifest): SkillPackManifest {
    return pack;
}

export function createMockContext(overrides: {
    params?: Record<string, unknown>;
    entries?: Array<Record<string, unknown>>;
    filesById?: Record<number, Uint8Array>;
    queryResponses?: Record<string, Array<Record<string, unknown>>>;
    config?: Record<string, string | number | boolean>;
    netResponses?: Record<string, { status: number; ok: boolean; headers?: Record<string, string>; text: string }>;
} = {}) {
    const logs: Array<{ level: string; message: string }> = [];
    const rows: Array<{ table: string; row: Record<string, unknown>; ref?: Record<string, unknown> }> = [];
    const findings: Array<Record<string, unknown>> = [];
    const bookmarks: Array<Record<string, unknown>> = [];
    const marks: Array<Record<string, unknown>> = [];
    const timeline: Array<Record<string, unknown>> = [];

    const ctx: MuscatPluginContext = {
        run: { runId: 'mock-run', packId: 'mock.pack', pluginId: 'mock.plugin', version: '0.1.0' },
        case: { name: 'Mock Case', timeZone: 'UTC', evidences: [{ id: 'ev-1', name: 'mock-ev', category: 'folder' }] },
        params: overrides.params ?? {},
        input: {},
        progress: {
            set: () => {},
            log: (level, message) => logs.push({ level, message }),
        },
        entries: {
            list: async () => overrides.entries ?? [],
            open: (ref) => ({
                read: async (offset = 0, length = 4096) => {
                    const fid = Number(ref.fileId ?? 0);
                    const buf = overrides.filesById?.[fid] ?? new Uint8Array(0);
                    return buf.subarray(offset, offset + length);
                },
                interpret: async () => ({}),
                applyTemplate: async () => null,
            }),
        },
        query: async (q) => {
            const key = Object.keys(overrides.queryResponses ?? {}).find((k) => q.includes(k));
            return { ok: true, rows: key ? overrides.queryResponses![key]! : [] };
        },
        emit: {
            row: async (table, row, ref) => {
                rows.push({ table, row, ref });
            },
            timeline: async (ev) => {
                timeline.push(ev as unknown as Record<string, unknown>);
            },
            bookmark: async (ref, opts) => {
                bookmarks.push({ ref, ...opts });
            },
            finding: async (draft) => {
                findings.push(draft as unknown as Record<string, unknown>);
            },
            mark: async (ref, verdict, tags, note) => {
                marks.push({ ref, verdict, tags, note });
            },
            watchlist: async () => {},
            graphEdge: async () => {},
        },
        net: {
            fetch: async (url) => {
                const hit = overrides.netResponses?.[url];
                return hit
                    ? { status: hit.status, ok: hit.ok, headers: hit.headers ?? {}, text: hit.text }
                    : { status: 404, ok: false, headers: {}, text: '' };
            },
        },
        config: overrides.config ?? {},
    };

    return { ctx, logs, rows, findings, bookmarks, marks, timeline };
}
