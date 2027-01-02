/**
 * Tool spec loading, argument validation and result shaping.
 *
 * tools.json is the single source of truth shared with the PyPI package.
 * The shaping here mirrors python/src/threatcluster_mcp/tools.py line for
 * line; the replay tests assert both produce the same JSON for the same
 * recorded API responses.
 */
import { readFileSync } from "node:fs";
import { z } from "zod";
import { ApiError, Budget, ThreatClusterClient, nowIso, type Json } from "./client.js";

// ---------------------------------------------------------------------------
// Spec
// ---------------------------------------------------------------------------
const PropertySchema: z.ZodType<any> = z.lazy(() => z.object({
  type: z.enum(["string", "integer", "boolean", "array", "number"]),
  description: z.string().optional(),
  enum: z.array(z.string()).optional(),
  default: z.any().optional(),
  minimum: z.number().optional(),
  maximum: z.number().optional(),
  minLength: z.number().optional(),
  maxLength: z.number().optional(),
  minItems: z.number().optional(),
  maxItems: z.number().optional(),
  pattern: z.string().optional(),
  items: PropertySchema.optional(),
}).strict());

const InputSchema = z.object({
  type: z.literal("object"),
  properties: z.record(z.string(), PropertySchema),
  required: z.array(z.string()),
  additionalProperties: z.literal(false),
}).strict();

const ToolSchema = z.object({
  name: z.string().regex(/^[a-z_]+$/),
  title: z.string(),
  description: z.string().min(20),
  inputSchema: InputSchema,
  endpoints: z.array(z.string()),
  credits: z.string(),
  credits_max: z.number().int().nonnegative(),
  annotations: z.object({ readOnlyHint: z.boolean().optional(), destructiveHint: z.boolean().optional(),
    idempotentHint: z.boolean().optional(), openWorldHint: z.boolean().optional() }).strict().optional(),
  arg_aliases: z.record(z.string(), z.string().nullable()).optional(),
}).strict();

const PromptSchema = z.object({
  name: z.string(),
  title: z.string(),
  description: z.string(),
  arguments: z.array(z.object({ name: z.string(), description: z.string().optional(), required: z.boolean().optional(),
    fallback: z.string().optional() }).strict()),
  template: z.string(),
}).strict();

export const SpecSchema = z.object({
  spec_version: z.number().int(),
  server: z.object({
    name: z.string(),
    title: z.string(),
    api_base: z.string().url(),
    site: z.string().url(),
    free_key_url: z.string().url(),
    env: z.record(z.string(), z.string()),
    instructions: z.string(),
  }).strict(),
  tools: z.array(ToolSchema).min(1),
  prompts: z.array(PromptSchema),
}).strict();

export type Spec = z.infer<typeof SpecSchema>;
export type ToolSpec = z.infer<typeof ToolSchema>;
export type PromptSpec = z.infer<typeof PromptSchema>;
export type PropertySpec = z.infer<typeof PropertySchema>;

let SPEC: Spec | null = null;

export function loadSpec(): Spec {
  if (SPEC === null) {
    const raw = readFileSync(new URL("../tools.json", import.meta.url), "utf8");
    SPEC = SpecSchema.parse(JSON.parse(raw));
  }
  return SPEC;
}

export function toolSpecs(): ToolSpec[] {
  return loadSpec().tools;
}

export function toolSpec(name: string): ToolSpec | undefined {
  return loadSpec().tools.find((t) => t.name === name);
}

export function promptSpecs(): PromptSpec[] {
  return loadSpec().prompts;
}

// ---------------------------------------------------------------------------
// Argument validation (same messages as the Python package)
// ---------------------------------------------------------------------------
export class ToolInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ToolInputError";
  }
}

function check(name: string, ps: PropertySpec, v: unknown): unknown {
  const t = ps.type;
  if (t === "string") {
    if (typeof v !== "string") throw new ToolInputError(`argument '${name}' must be a string`);
    if (ps.enum && !ps.enum.includes(v)) throw new ToolInputError(`argument '${name}' must be one of: ${ps.enum.join(", ")}`);
    const lo = ps.minLength, hi = ps.maxLength;
    const len = Array.from(v).length;
    if ((lo !== undefined && len < lo) || (hi !== undefined && len > hi)) {
      throw new ToolInputError(`argument '${name}' must be between ${lo || 0} and ${hi !== undefined ? hi : "unlimited"} characters`);
    }
    if (ps.pattern && !new RegExp(ps.pattern).test(v)) {
      throw new ToolInputError(`argument '${name}' does not match the expected format (${ps.description || ps.pattern})`);
    }
    return v;
  }
  if (t === "integer") {
    if (typeof v !== "number" || !Number.isInteger(v)) throw new ToolInputError(`argument '${name}' must be an integer`);
    // Out of range is clamped, not refused: an agent asking for limit=15 on a
    // tool capped at 10 should get the 10 results, not an error.
    let n: number = v;
    const lo = ps.minimum, hi = ps.maximum;
    if (lo !== undefined && lo !== null && n < lo) n = lo;
    if (hi !== undefined && hi !== null && n > hi) n = hi;
    return n;
  }
  if (t === "boolean") {
    if (typeof v !== "boolean") throw new ToolInputError(`argument '${name}' must be true or false`);
    return v;
  }
  if (t === "array") {
    if (typeof v === "string") {
      // "a, b c" for a list of strings: agents often send one string.
      v = ps.items && ps.items.type === "string" ? splitList(v) : v;
    }
    if (!Array.isArray(v)) throw new ToolInputError(`argument '${name}' must be a list`);
    if (ps.minItems !== undefined && ps.minItems !== null && v.length < ps.minItems) {
      throw new ToolInputError(`argument '${name}' must be a list of at least ${ps.minItems} items`);
    }
    if (ps.maxItems !== undefined && v.length > ps.maxItems) {
      throw new ToolInputError(`argument '${name}' must be a list of at most ${ps.maxItems} items`);
    }
    return ps.items ? v.map((x, i) => check(`${name}[${i}]`, ps.items, x)) : v.slice();
  }
  return v;
}

/** Validate `args` against a tool's inputSchema and fill defaults.
 *
 * `aliases` (the tool's `arg_aliases` in tools.json) renames argument names
 * agents commonly guess; an alias mapped to null drops the argument. An alias
 * never overrides the real argument when both are sent. */
const TOKEN_RE = /^(?:cve-\d{4}-\d+|[0-9a-f]{32,128}|\S*[.:\[\]]\S*)$/i;

/** One string sent for a list. Commas, semicolons and newlines always separate;
 * spaces separate only when every piece looks like an indicator or a CVE id
 * ("1.2.3.4 evil[.]com"), so "Palo Alto, Okta" stays two topics. */
export function splitList(v: string): string[] {
  const parts = v.split(/[,;\n]+/).map((x) => x.trim()).filter((x) => x);
  const out: string[] = [];
  for (const p of parts) {
    const toks = p.split(/\s+/).filter((x) => x);
    if (toks.length > 1 && toks.every((t) => TOKEN_RE.test(t))) out.push(...toks);
    else out.push(p);
  }
  return out;
}

/** '7d' -> 7 and '24h' -> 1, for agents that send a tool which takes `days`
 *  the time_filter other tools take. Anything else is left for the type check. */
export function windowToDays(v: unknown): unknown {
  const m = typeof v === "string" ? /^\s*(\d{1,4})\s*([hd])\s*$/i.exec(v) : null;
  if (!m) return v;
  const n = Number(m[1]);
  return m[2].toLowerCase() === "d" ? n : Math.max(1, Math.ceil(n / 24));
}

export function validateArgs(schema: ToolSpec["inputSchema"], args: unknown,
                             aliases?: Record<string, string | null> | null): Record<string, unknown> {
  if (args === null || args === undefined) args = {};
  if (typeof args !== "object" || Array.isArray(args)) throw new ToolInputError("arguments must be an object");
  let a = args as Record<string, unknown>;
  const props = schema.properties;
  if (aliases && Object.keys(aliases).length) {
    a = { ...a };
    for (const [alias, real] of Object.entries(aliases)) {
      if (Object.prototype.hasOwnProperty.call(a, alias) && !Object.prototype.hasOwnProperty.call(props, alias)) {
        const v = a[alias];
        delete a[alias];
        if (real && Object.prototype.hasOwnProperty.call(props, real) && (a[real] === null || a[real] === undefined)) {
          a[real] = real === "days" ? windowToDays(v) : v;
        }
      }
    }
  }
  for (const k of Object.keys(a)) {
    if (!(k in props)) throw new ToolInputError(`unknown argument '${k}'`);
  }
  for (const k of schema.required) {
    if (a[k] === null || a[k] === undefined) throw new ToolInputError(`missing required argument '${k}'`);
  }
  const out: Record<string, unknown> = {};
  for (const [k, ps] of Object.entries(props)) {
    if (k in a && a[k] !== null && a[k] !== undefined) out[k] = check(k, ps, a[k]);
    else if (ps.default !== undefined) out[k] = ps.default;
  }
  return out;
}

/** What a batch lookup adds when a rate limit stops it part way: the results so far are kept. */
function rateLimited(e: ApiError, left: string[]): Record<string, unknown> {
  const wait = e.retryAfter !== null && e.retryAfter !== undefined ? ` in ${e.retryAfter} seconds` : " later";
  return { not_checked: left, stopped: `Rate limit reached. Look up the not_checked items again${wait}; they have no result yet.` };
}

/** `fn` over `items`, SEARCH_PARALLEL at a time, results in item order. A failure
 *  is raised once its batch has finished, and no later batch starts. */
export async function gatherInOrder<A, B>(budget: Budget, fn: (x: A) => Promise<B>, items: A[]): Promise<B[]> {
  const out: B[] = [];
  for (let i = 0; i < items.length; i += SEARCH_PARALLEL) {
    budget.batchLow = null;
    const batch = await Promise.allSettled(items.slice(i, i + SEARCH_PARALLEL).map(fn));
    budget.settleBatch();
    for (const r of batch) {
      if (r.status === "rejected") throw r.reason;
      out.push(r.value);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Shaping helpers (mirrored from tools.py)
// ---------------------------------------------------------------------------
const STOP_WORDS = new Set(["the", "a", "an", "of", "in", "on", "for", "to", "and", "or", "with", "by", "from", "at", "is",
  "are", "was", "were", "be", "about", "into", "recent", "recently", "latest", "new", "attack", "attacks", "incident",
  "incidents", "threat", "threats"]);
const WORD_RE = /[A-Za-z0-9][A-Za-z0-9.\-]+/g;
const PRIMARY_ENTITY_TYPES = ["apt_group", "ransomware_group", "malware", "tool", "campaign", "cve", "company", "platform",
  "country", "industry", "attack_type", "mitre_attack"];
const INDICATOR_TYPES = new Set(["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "btc", "eth", "xmr"]);
const MAX_SEARCH_CALLS = 8;
/** Terms of one search stage are independent, so they are fetched together. Kept
 *  small: one search must not take a handful of API connections at once. */
const SEARCH_PARALLEL = 3;
const TIME_FILTER_DAYS: Record<string, number> = { "24h": 1, "7d": 7, "14d": 14, "30d": 30, "90d": 90 };
/** A stage is good enough to stop laddering at this many hits. */
const ENOUGH_HITS = 3;
/** Words fanned out per search_everything call; caps the credit cost. */
const MAX_SEARCH_WORDS = 4;
/** search_everything sums three buckets, so a stage must be both wide enough
 *  and spread across more than one bucket to stop the ladder. */
const ENOUGH_HITS_EVERYTHING = 8;
const MIN_BUCKETS_EVERYTHING = 2;
const MAX_BATCH_CVES = 20;
const MAX_BATCH_IOCS = 25;
/** Every link an agent cites carries this, so visits from agent answers are attributable. */
export const LINK_TAG = "?utm_source=mcp&utm_medium=agent";
const IOC_KEYS = ["type", "ioc_type", "value", "confidence", "reason", "context", "first_seen", "last_seen", "source", "tags"];

const g = (o: any, k: string): any => (o && typeof o === "object" && o[k] !== undefined ? o[k] : null);

/** Python's dict.get(k, default): the default only when the key is absent. */
const getd = (o: any, k: string, d: unknown): any => (o && typeof o === "object" && k in o ? (o[k] === undefined ? null : o[k]) : d);

/** Python truthiness. */
const truthy = (v: unknown): boolean => {
  if (v === null || v === undefined || v === false || v === 0 || v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v as object).length > 0;
  return true;
};

/** Python's str() for the scalars an API row can hold. */
/** str(x) where x is a truthy-or-"" value: same as pyStr except "" stays "". */
const pyStrOrEmpty = (v: unknown): string => (v === "" ? "" : pyStr(v));
const pyStr = (v: unknown): string => (v === null || v === undefined ? "None" : v === true ? "True" : v === false ? "False" : String(v));

/** Python's int() for a count field (number, numeric string or null). */
const pyInt = (v: unknown): number => {
  if (typeof v === "number") return Math.trunc(v);
  if (typeof v === "boolean") return v ? 1 : 0;
  const n = parseInt(String(v).trim(), 10);
  return Number.isFinite(n) ? n : 0;
};

/** Python's round(): half to even. */
/** Python's round(x, 2) for the two-decimal values used here (e.g. 95 / 100). */
export function pyRound2(x: number): number {
  return pyRound(x * 100) / 100;
}

export function pyRound(x: number): number {
  const f = Math.floor(x);
  const d = x - f;
  if (d > 0.5) return f + 1;
  if (d < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

export function trunc(s: unknown, n: number): string | null {
  if (s === null || s === undefined) return null;
  const str = String(s);
  const cps = Array.from(str);
  return cps.length <= n ? str : cps.slice(0, n).join("").trimEnd() + "…";
}

const SCORE_RE = /^-?[0-9]+(\.[0-9]+)?$/;

/** A CVSS score as a number: the API sends v3 as a number and v4 as a string ("9.5"). */
export function scoreNum(v: unknown): unknown {
  if (typeof v === "string" && SCORE_RE.test(v)) return Number(v);
  return v;
}

/** The CVSS block and its vector: v3 when the CVE has a v3 score, else v4 when it has one. */
export function cvssOf(c: any): [Record<string, unknown>, unknown] {
  if (g(c, "cvss_v3_score") === null && g(c, "cvss_v4_score") !== null) {
    return [{ score: scoreNum(g(c, "cvss_v4_score")), severity: g(c, "cvss_v4_severity"), version: "4.0" }, g(c, "cvss_v4_vector")];
  }
  return [{ score: scoreNum(g(c, "cvss_v3_score")), severity: g(c, "cvss_v3_severity"),
    version: g(c, "cvss_v3_score") !== null ? "3.x" : null }, g(c, "cvss_v3_vector")];
}

/** The Monday (YYYY-MM-DD) of the UTC week that contains `now`. */
export function weekMonday(now: Date): string {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
  return d.toISOString().slice(0, 10);
}

export function dateOnly(v: unknown): string | null {
  if (v === null || v === undefined || v === "") return null;
  return String(v).slice(0, 10);
}

export function shortId(clusterId: unknown): string {
  return String(clusterId || "").replace(/-/g, "").slice(-8);
}

export function wordsOf(query: string): string[] {
  return (query.match(WORD_RE) || []).filter((w) => !STOP_WORDS.has(w.toLowerCase()));
}

/** Map a day count onto the nearest backend time_filter that is >= it.
 *
 * Previously anything over 7 became "30d", so days=90 searched 30 days and
 * reported window_searched="30d" with no indication the request had been
 * narrowed. The backend allowlists 14d/30d/90d and applies its own per-tier
 * clamp, so send the real window and let the server decide. */
export function daysToTimeFilter(days: number | null | undefined): string {
  if (days === null || days === undefined) return "7d";
  if (days <= 1) return "24h";
  if (days <= 7) return "7d";
  if (days <= 14) return "14d";
  if (days <= 30) return "30d";
  return "90d";
}

/** Python's urllib.parse.quote(value, safe='') — encodes !'()* too. */
export function pyQuote(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

export function normaliseEntities(ents: unknown): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  if (ents && typeof ents === "object" && !Array.isArray(ents)) {
    for (const [t, vals] of Object.entries(ents as Record<string, unknown>)) {
      if (!Array.isArray(vals)) continue;
      out[t] = vals.map((v) => (v && typeof v === "object" ? String((v as any).value || (v as any).entity_value || "") : String(v)));
    }
  } else if (Array.isArray(ents)) {
    for (const row of ents) {
      if (row && typeof row === "object" && (row as any).entity_type) {
        const t = String((row as any).entity_type);
        (out[t] ||= []).push(String((row as any).entity_value || (row as any).value || ""));
      }
    }
  }
  const cleaned: Record<string, string[]> = {};
  for (const [t, vals] of Object.entries(out)) {
    const kept = vals.filter((v) => v);
    if (kept.length) cleaned[t] = kept;
  }
  return cleaned;
}

function pickTypes(ents: Record<string, string[]>, n: number): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const t of PRIMARY_ENTITY_TYPES) if (ents[t] && ents[t].length) out[t] = ents[t].slice(0, n);
  return out;
}

export class Shaper {
  readonly site: string;
  constructor(site: string) {
    this.site = site.replace(/\/+$/, "");
  }

  clusterUrl(c: any): string {
    const ident = g(c, "slug") || g(c, "short_id") || shortId(g(c, "cluster_id"));
    return `${this.site}/cluster/${ident}${LINK_TAG}`;
  }
  entityUrl(etype: string, value: string): string {
    return `${this.site}/entities/${String(etype).replace(/_/g, "-")}/${pyQuote(String(value))}${LINK_TAG}`;
  }
  groupUrl(group: string): string {
    return `${this.site}/dark-web/group/${pyQuote(String(group))}${LINK_TAG}`;
  }
  victimUrl(v: any): string {
    if (g(v, "id")) return `${this.site}/dark-web/victim/${pyQuote(String(v.id))}${LINK_TAG}`;
    return this.groupUrl(String(g(v, "group") || ""));
  }
  cveUrl(cveId: string): string {
    return `${this.site}/entities/cve/${pyQuote(String(cveId).toUpperCase())}${LINK_TAG}`;
  }

  cluster(c: any, summaryChars = 350): Record<string, unknown> {
    const ents = normaliseEntities(g(c, "entities"));
    return {
      cluster_id: g(c, "cluster_id"),
      short_id: g(c, "short_id") || shortId(g(c, "cluster_id")),
      title: g(c, "ai_title") || g(c, "title"),
      date: dateOnly(g(c, "date_range_latest") || g(c, "updated_at") || g(c, "created_at")),
      threat_score: g(c, "threat_score"),
      article_count: g(c, "article_count"),
      summary: trunc(g(c, "ai_summary"), summaryChars),
      sources: (Array.isArray(c.sources) ? c.sources : []).slice(0, 5),
      entities: pickTypes(ents, 6),
      url: this.clusterUrl(c),
    };
  }

  clusterBrief(c: any): Record<string, unknown> {
    return {
      cluster_id: g(c, "cluster_id"),
      title: g(c, "ai_title") || g(c, "title"),
      date: dateOnly(g(c, "date_range_latest") || g(c, "updated_at") || g(c, "created_at")),
      threat_score: g(c, "threat_score"),
      url: this.clusterUrl(c),
    };
  }

  clusterDetail(c: any): Record<string, unknown> {
    const ents = normaliseEntities(g(c, "entities"));
    const timeline: any[] = (Array.isArray(c.timeline) ? c.timeline : []).filter((e: any) => e && typeof e === "object");
    const articles: any[] = (Array.isArray(c.articles) ? c.articles : []).filter((a: any) => a && typeof a === "object" && !a.is_reference_only);
    const out: Record<string, unknown> = {
      cluster_id: g(c, "cluster_id"),
      short_id: g(c, "short_id") || shortId(g(c, "cluster_id")),
      title: g(c, "ai_title") || g(c, "title"),
      date: dateOnly(g(c, "date_range_latest") || g(c, "updated_at") || g(c, "created_at")),
      first_seen: dateOnly(g(c, "date_range_earliest") || g(c, "created_at")),
      threat_score: g(c, "threat_score"),
      article_count: g(c, "article_count"),
      summary: trunc(g(c, "ai_summary"), 1500),
      analysis: g(c, "enhanced_summary") ? trunc(c.enhanced_summary, 1200) : null,
      keywords: (Array.isArray(c.keywords) ? c.keywords : []).slice(0, 10),
      sources: (Array.isArray(c.sources) ? c.sources : []).slice(0, 10),
      timeline: timeline.slice(0, 8).map((e) => ({
        date: dateOnly(g(e, "date")),
        event: trunc(g(e, "event") || g(e, "description"), 200),
        detail: trunc(g(e, "detail"), 240),
        source: g(e, "source"),
        source_url: g(e, "source_url"),
      })),
      timeline_truncated: Boolean(g(c, "timeline_truncated")) || timeline.length > 8,
      // email entities are personal identifiers; never surface them in agent responses
      entities: Object.fromEntries(Object.entries(ents).filter(([t]) => t !== "email").map(([t, vals]) => [t, vals.slice(0, 10)])),
      articles: articles.slice(0, 8).map((a) => ({
        date: dateOnly(g(a, "pub_date")),
        source: g(a, "source"),
        title: g(a, "title"),
        url: g(a, "url"),
      })),
      url: this.clusterUrl(c),
      tier: g(c, "tier"),
    };
    if (out.analysis === null) delete out.analysis;
    return out;
  }

  cve(c: any, full: boolean): Record<string, unknown> {
    const [cvss, vector] = cvssOf(c);
    const out: Record<string, unknown> = {
      cve_id: g(c, "cve_id"),
      description: trunc(g(c, "description"), full ? 600 : 240),
      cvss,
      epss: { score: g(c, "epss_score"), percentile: g(c, "epss_percentile") },
      in_kev: g(c, "in_kev"),
      kev_added_date: g(c, "kev_added_date"),
      kev_due_date: g(c, "kev_due_date"),
      ransomware_use: g(c, "ransomware_use"),
      has_exploit: g(c, "has_exploit"),
      exploit_count: g(c, "exploit_count"),
      vendors: (Array.isArray(c.affected_vendors) ? c.affected_vendors : []).slice(0, 10),
      products: (Array.isArray(c.affected_products) ? c.affected_products : []).slice(0, 10),
      published: dateOnly(g(c, "published_date")),
      last_modified: dateOnly(g(c, "last_modified")),
      url: this.cveUrl(String(g(c, "cve_id") || "")),
    };
    if (full) {
      out.affected = cpeProducts(g(c, "cpe_configurations"));
      out.first_exploit_date = dateOnly(g(c, "first_exploit_date"));
      cvss.vector = vector;
      out.cwe_ids = Array.isArray(c.cwe_ids) ? c.cwe_ids.slice() : [];
      out.exploit_urls = (Array.isArray(c.exploit_urls) ? c.exploit_urls : [])
        .map((e: any) => (isObj(e) ? g(e, "url") : pyStr(e))).slice(0, 5);
      const refs: any[] = Array.isArray(c.reference_urls) ? c.reference_urls : [];
      out.references = refs.map((r) => (r && typeof r === "object" ? g(r, "url") : String(r))).slice(0, 5);
    }
    return out;
  }

  victim(v: any): Record<string, unknown> {
    return {
      date: dateOnly(g(v, "discovered") || g(v, "first_seen")),
      group: g(v, "group") || g(v, "group_name"),
      victim: g(v, "name") || g(v, "victim_name"),
      sector: g(v, "sector"),
      country: g(v, "country"),
      website: g(v, "website"),
      url: this.victimUrl(v),
    };
  }
}

/** 'vendor product (versions)' per vulnerable CPE, deduplicated, max 8. */
export function cpeProducts(cfgs: unknown): string[] {
  const out: string[] = [];
  for (const c of arr(cfgs)) {
    if (!isObj(c) || c.vulnerable === false || !truthy(g(c, "product"))) continue;
    const rng: string[] = [];
    if (truthy(g(c, "version_start"))) rng.push((g(c, "version_start_op") !== "excluding" ? ">=" : ">") + pyStr(c.version_start));
    if (truthy(g(c, "version_end"))) rng.push((g(c, "version_end_op") !== "including" ? "<" : "<=") + pyStr(c.version_end));
    const s = `${pyStr(g(c, "vendor"))} ${pyStr(c.product)}` + (rng.length ? ` (${rng.join(" ")})` : "");
    if (!out.includes(s)) out.push(s);
  }
  return out.slice(0, 8);
}

const DEFANG: Array<[string, string]> = [["hxxps://", "https://"], ["hxxp://", "http://"], ["[.]", "."], ["(.)", "."], ["{.}", "."],
  ["[:]", ":"], ["[@]", "@"], ["[at]", "@"], ["[dot]", "."]];
const HASH_LEN: Record<number, string> = { 32: "md5", 40: "sha1", 64: "sha256" };
const IPV4_RE = /^\p{Nd}{1,3}(\.\p{Nd}{1,3}){3}$/u;

export function refang(v: string): string {
  v = v.trim().replace(/^['"<>]+|['"<>]+$/g, "");
  for (const [a, b] of DEFANG) v = v.split(a).join(b);
  return v;
}

export function guessIndicatorType(v: string): string {
  if (IPV4_RE.test(v)) return "ipv4";
  if (v.includes(":") && /^[0-9A-Fa-f:]+$/.test(v)) return "ipv6";
  if (/^[0-9A-Fa-f]+$/.test(v) && HASH_LEN[v.length]) return HASH_LEN[v.length];
  if (/^[a-z]+:\/\//iu.test(v)) return "url";
  if (v.includes("@")) return "email";
  if (/^cve-\p{Nd}{4}-\p{Nd}{4,}$/iu.test(v)) return "cve";
  if (v.includes(".")) return "domain";
  return "unknown";
}

/** The attack flow as ordered steps an agent can quote: ATT&CK technique, what happened,
 *  the outlets that report it and up to 3 D3FEND countermeasures. Edges become "next" ids. */
function compactAttackFlow(body: any): Record<string, unknown> {
  const flow = isObj(body) && isObj(body.flow) ? body.flow : {};
  const nxt: Record<string, string[]> = {};
  for (const e of arr(flow.edges)) {
    if (isObj(e) && e.source && e.target) (nxt[String(e.source)] ||= []).push(String(e.target));
  }
  const steps: Record<string, unknown>[] = [];
  for (const n of arr(flow.nodes)) {
    if (!isObj(n)) continue;
    const step: Record<string, unknown> = {};
    for (const k of ["id", "label", "type", "tactic", "technique", "evidence"]) if (n[k]) step[k] = n[k];
    if (n.sources && (!Array.isArray(n.sources) || n.sources.length)) step.reported_by = n.sources;
    const cms = arr(n.countermeasures).filter(isObj);
    if (cms.length) {
      step.countermeasures = cms.slice(0, 3).map((c: any) => {
        const r: Record<string, unknown> = {};
        for (const k of ["id", "label", "tactic"]) if (c[k]) r[k] = c[k];
        return r;
      });
    }
    if (nxt[String(n.id)]?.length) step.next = nxt[String(n.id)];
    steps.push(step);
  }
  const out: Record<string, unknown> = { steps };
  if (flow.confidence) out.confidence = flow.confidence;
  return out;
}

function compactIoc(row: any): any {
  if (!row || typeof row !== "object") return row;
  const picked: Record<string, unknown> = {};
  for (const k of IOC_KEYS) if (k in row) picked[k] = row[k];
  return Object.keys(picked).length ? picked : row;
}

const arr = (v: unknown): any[] => (Array.isArray(v) ? v : []);
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);

// ---------------------------------------------------------------------------
// Runner: one method per tool
// ---------------------------------------------------------------------------
type ToolResult = [Record<string, unknown>, number];

/** One notice for a tool result: the API's own object when there was one,
 *  otherwise the messages joined and the link fields of the first that has them. */
export function mergeNotices(notices: Record<string, unknown>[]): Record<string, unknown> {
  if (notices.length === 1) return { ...notices[0] };
  const out: Record<string, unknown> = {
    code: notices[0].code || "tier_clamped",
    message: notices.map((n) => String(n.message)).join(" "),
  };
  for (const key of ["tier", "upgrade_url", "trial_url", "checkout_url", "trial_ends"]) {
    const hit = notices.find((n) => n[key]);
    if (hit) out[key] = hit[key];
  }
  if (notices.some((n) => n.trial_started)) out.trial_started = true;
  return out;
}

export class ToolRunner {
  readonly shape: Shaper;
  /** The clock ransomware_trends uses to spot the current, unfinished week; tests replace it. */
  now: () => Date = () => new Date();
  constructor(readonly client: ThreatClusterClient) {
    this.shape = new Shaper(client.site);
  }

  async run(name: string, args: Record<string, any>): Promise<Record<string, unknown>> {
    const fn = (this as any)[`tool_${name}`];
    if (typeof fn !== "function") throw new ToolInputError(`unknown tool '${name}'`);
    // The API's additive `notice` (a tier clamp, the free field strip or delay, a
    // Starter trial that started with the call, the checkout link once the trial
    // is spent) used to stop here: every tool rebuilds its answer from the rows.
    // Collect each distinct notice the calls returned and pass it through.
    const notices: Record<string, unknown>[] = [];
    const client = this.client as any;
    const collect = (body: unknown): void => {
      const n = body && typeof body === "object" && !Array.isArray(body) ? (body as any).notice : null;
      if (n && typeof n === "object" && n.message && notices.every((x) => x.message !== n.message)) notices.push(n);
    };
    const orig = client.get;
    client.get = async (path: string, params: Record<string, unknown> = {}) => {
      const [body, c] = await orig.call(this.client, path, params);
      collect(body);
      return [body, c];
    };
    const origSend = client.send;
    client.send = async (method: string, path: string, params: Record<string, unknown> | null = null,
                         body: Record<string, unknown> | null = null) => {
      const [out, c] = await origSend.call(this.client, method, path, params, body);
      collect(out);
      return [out, c];
    };
    let data: Record<string, unknown>, cost: number;
    try {
      [data, cost] = (await fn.call(this, args)) as ToolResult;
    } finally {
      delete client.get;
      delete client.send;
    }
    const result: Record<string, unknown> = { tool: name, as_of: nowIso(), cost, budget: this.client.budget.brief(), ...data };
    if (notices.length) result.notice = mergeNotices(notices);
    return result;
  }

  async tool_search_threats(a: { query: string; alternatives?: string[]; days?: number; limit: number }): Promise<ToolResult> {
    const query = a.query.trim();
    const alts = (a.alternatives || []).map((x) => x.trim()).filter((x) => x);
    const words = wordsOf(query);
    const days = a.days ?? null;
    const initialTf = daysToTimeFilter(days);
    const stages: Array<[string, string[], boolean]> = [["phrase", [query, ...alts], false]];
    if (words.length >= 2) stages.push(["words", words.slice(0, 4), true]);
    let calls = 0, cost = 0;
    const termsSearched: string[] = [];
    let found: any[] = [];
    let matchedStage: string | null = null;
    let windowUsed = initialTf;
    let widened = false;
    let lookbackDays: number | null = null;

    const fetchTerm = async (term: string, tf: string): Promise<any[]> => {
      calls += 1;
      termsSearched.push(term);
      const [body, c] = await this.client.get("/threats", { keyword: term, limit: 10, time_filter: tf });
      cost += c;
      if (isObj(body) && body.time_filter) windowUsed = String(body.time_filter);
      if (isObj(body) && Number.isInteger(body.lookback_days)) lookbackDays = body.lookback_days;
      return arr(body?.threats).filter((r) => isObj(r) && r.cluster_id);
    };
    const dedupe = (rows: any[]): any[] => {
      const seen = new Set<string>();
      const out: any[] = [];
      for (const r of rows) {
        const cid = String(r.cluster_id);
        if (!seen.has(cid)) { seen.add(cid); out.push(r); }
      }
      return out;
    };

    const windows = [initialTf, ...["30d", "90d"].filter(
      (w) => (TIME_FILTER_DAYS[w] ?? 0) > (TIME_FILTER_DAYS[initialTf] ?? 0))];
    for (let wi = 0; wi < windows.length; wi++) {
      const tf = windows[wi];
      const foundBefore = found.length;
      for (const [, terms, isWords] of stages) {
        if (calls >= MAX_SEARCH_CALLS) break;
        const perTerm: any[][] = await gatherInOrder(this.client.budget, (term: string) => fetchTerm(term, tf),
          terms.slice(0, MAX_SEARCH_CALLS - calls));
        if (!perTerm.length) continue;
        if (isWords) {
          const ids = perTerm.map((rows) => new Set(rows.map((r) => String(r.cluster_id))));
          const common = ids.length ? [...ids[0]].filter((id) => ids.every((s) => s.has(id))) : [];
          const commonSet = new Set(common);
          const allWords = dedupe(perTerm.flat().filter((r) => commonSet.has(String(r.cluster_id))));
          if (allWords.length > found.length) { found = allWords; matchedStage = "all words"; }
          if (found.length >= 3) break;
          const anyWord = dedupe(perTerm.flat());
          if (anyWord.length > found.length) { found = anyWord; matchedStage = "any word"; }
        } else {
          const rows = dedupe(perTerm.flat());
          if (rows.length > found.length) { found = rows; matchedStage = "phrase"; }
        }
        if (found.length >= 3) break;
      }
      if (wi > 0 && found.length > foundBefore) widened = true;
      if (found.length >= 3 || calls >= MAX_SEARCH_CALLS) break;
      if (lookbackDays !== null && lookbackDays <= (TIME_FILTER_DAYS[tf] ?? 7)) break;
    }
    found.sort((x, y) => (y.threat_score || 0) - (x.threat_score || 0));
    return [{
      query,
      alternatives: alts,
      days,
      window_searched: windowUsed,
      widened_beyond_days: widened,
      matched_stage: found.length ? matchedStage : null,
      terms_searched: termsSearched,
      api_calls: calls,
      count: Math.min(found.length, a.limit),
      clusters: found.slice(0, a.limit).map((c) => this.shape.cluster(c)),
    }, cost];
  }

  /** Unified search with the same fallback ladder as search_threats.
   *
   * GET /search is a literal substring match, so a descriptive query
   * ("Qilin ransomware group") matched nothing while its head word ("Qilin")
   * matched 24 hits — and the empty result was indistinguishable from an
   * empty corpus. Retry with progressively looser terms and report which
   * stage matched. */
  async tool_search_everything(a: { query: string; days?: number; limit: number }): Promise<ToolResult> {
    const q0 = a.query.trim();
    const qWords = wordsOf(q0).slice(0, MAX_SEARCH_WORDS);
    const BUCKETS = ["clusters", "entities", "darkweb"] as const;
    const keyOf = (bucket: string, r: Record<string, unknown>): string => {
      if (bucket === "clusters") return String(g(r, "cluster_id") ?? g(r, "short_id") ?? JSON.stringify(r));
      if (bucket === "entities") return `${g(r, "entity_type")}\u241f${g(r, "entity_value")}`;
      return String(g(r, "url") ?? `${g(r, "type")}\u241f${g(r, "name")}`);
    };
    const merge = (bodies: Record<string, unknown>[], commonOnly: boolean): Record<string, unknown> => {
      const out: Record<string, unknown> = {};
      for (const bucket of BUCKETS) {
        const perWord = bodies.map((b) => {
          const m = new Map<string, Record<string, unknown>>();
          for (const r of arr(b[bucket])) if (isObj(r)) m.set(keyOf(bucket, r as Record<string, unknown>), r as Record<string, unknown>);
          return m;
        }).filter((m) => (commonOnly ? m.size > 0 : true));
        if (!perWord.length) { out[bucket] = []; continue; }
        let keys = new Set(perWord[0]!.keys());
        for (const m of perWord.slice(1)) {
          keys = commonOnly
            ? new Set([...keys].filter((k) => m.has(k)))
            : new Set([...keys, ...m.keys()]);
        }
        const seen = new Set<string>(); const rows: Record<string, unknown>[] = [];
        for (const m of perWord) for (const [k, r] of m) if (keys.has(k) && !seen.has(k)) { seen.add(k); rows.push(r); }
        out[bucket] = rows;
      }
      for (const meta of ["days", "lookback_days", "total"]) {
        const hit = bodies.find((b) => b[meta] !== undefined && b[meta] !== null);
        if (hit) out[meta] = hit[meta];
      }
      return out;
    };
    const size = (b: Record<string, unknown>) => BUCKETS.reduce((n, k) => n + arr(b[k]).length, 0);
    const buckets = (b: Record<string, unknown>) => BUCKETS.reduce((n, k) => n + (arr(b[k]).length ? 1 : 0), 0);
    /** Stop laddering only on an answer that is wide AND not one-sided. */
    const goodEnough = (b: Record<string, unknown>) => size(b) >= ENOUGH_HITS_EVERYTHING && buckets(b) >= MIN_BUCKETS_EVERYTHING;

    let body: Record<string, unknown> = {};
    let cost = 0;
    let matched_stage: string | null = null;
    let best = -1;

    // Stage 1: the phrase exactly as asked.
    {
      const [b, c] = await this.client.get("/search", { q: q0, limit: a.limit, days: a.days ?? null });
      cost += c;
      body = isObj(b) ? (b as Record<string, unknown>) : {};
      matched_stage = "phrase"; best = size(body);
    }
    // Stages 2 and 3 fan out ONE CALL PER WORD, the way search_threats does.
    // Joining the words back into a string only re-ran the phrase (GET /search
    // is a substring match), and picking the longest word chose "ransomware"
    // over "Qilin" — 2,250 generic clusters instead of the 135 that matter.
    if (!goodEnough(body) && qWords.length >= 2) {
      const per: Record<string, unknown>[] = [];
      for (const [wb, wc] of await gatherInOrder(
        this.client.budget, (w: string) => this.client.get("/search", { q: w, limit: a.limit, days: a.days ?? null }),
        qWords.filter((w) => w.length >= 2))) {
        cost += wc;
        per.push(isObj(wb) ? (wb as Record<string, unknown>) : {});
      }
      if (per.length) {
        const both = merge(per, true);
        if (size(both) > best) { body = both; matched_stage = "all words"; best = size(both); }
        if (!goodEnough(body)) {
          const either = merge(per, false);
          if (size(either) > best) { body = either; matched_stage = "any word"; best = size(either); }
        }
      }
    }
    // email entities are personal identifiers: only return them when the
    // query itself asks for one (contains an @), never on generic searches
    const entityRows = arr(body.entities).filter((e) => isObj(e) && (g(e, "entity_type") !== "email" || q0.includes("@")));
    const entities = entityRows.slice(0, a.limit).map((e) => ({
      type: g(e, "entity_type"),
      value: g(e, "entity_value"),
      cluster_count: g(e, "cluster_count"),
      article_count: g(e, "article_count"),
      url: this.shape.entityUrl(String(g(e, "entity_type") || ""), String(g(e, "entity_value") || "")),
    }));
    const darkweb: Record<string, unknown>[] = [];
    for (const d of arr(body.darkweb).slice(0, a.limit)) {
      if (!isObj(d)) continue;
      const kind = g(d, "type");
      const url = kind === "victim" ? this.shape.victimUrl(d)
        : kind === "group" ? this.shape.groupUrl(String(g(d, "name") || ""))
        : `${this.shape.site}/dark-web`;
      darkweb.push({ type: kind, name: g(d, "name"), date: dateOnly(g(d, "date")), group: g(d, "group"),
        country: g(d, "country"), sector: g(d, "sector"), url });
    }
    // 15 Oct 2026: the API now understands the query itself (aliases, spacing,
    // loose CVE ids, indicators, typo correction, a word stage). Pass its
    // account through: terms_searched, corrected_to, did_you_mean, indicator.
    // An indicator answer (seen: false) is a result, not an empty corpus.
    const server: Record<string, unknown> = {};
    for (const k of ["terms_searched", "corrected_to", "did_you_mean", "indicator"]) {
      const v = g(body, k);
      if (v !== undefined && v !== null) server[k] = v;
    }
    if (matched_stage === "phrase" && typeof g(body, "matched_stage") === "string") matched_stage = String(g(body, "matched_stage"));
    return [{
      query: q0,
      matched_stage,
      ...server,
      days: g(body, "days") || g(body, "lookback_days"),
      total: g(body, "total"),
      clusters: arr(body.clusters).slice(0, a.limit).filter(isObj).map((c) => this.shape.cluster(c)),
      entities,
      darkweb,
    }, cost];
  }

  async tool_newest_threats(a: { time_filter: string; limit: number; sort_by: string }): Promise<ToolResult> {
    const [body, cost] = await this.client.get("/threats", { time_filter: a.time_filter, limit: a.limit, sort_by: a.sort_by });
    const threats = arr(body.threats);
    return [{
      time_filter: g(body, "time_filter") || a.time_filter,
      sort_by: a.sort_by,
      count: threats.length,
      clusters: threats.slice(0, a.limit).filter(isObj).map((c) => this.shape.cluster(c, 300)),
    }, cost];
  }

  async tool_get_threat(a: { identifier: string; include_iocs: boolean; include_attack_flow?: boolean; include_hunt_queries?: boolean }): Promise<ToolResult> {
    // A cited URL comes back as the identifier: keep only its last path segment.
    let ident = a.identifier.trim().split("?")[0].split("#")[0].replace(/\/+$/, "");
    if (ident.includes("/")) ident = ident.slice(ident.lastIndexOf("/") + 1);
    let [body, cost] = await this.client.get(`/threats/${pyQuote(ident)}`);
    const out = this.shape.clusterDetail(body);
    if (a.include_iocs) {
      const cid = String(g(body, "cluster_id") || ident);
      const [iocs, c2] = await this.client.get(`/threats/${pyQuote(cid)}/iocs`, { format: "json" });
      cost += c2;
      let rows: any[] | null = isObj(iocs) ? (iocs.iocs ?? null) : null;
      if (rows === null && Array.isArray(iocs)) rows = iocs;
      rows = rows || [];
      const kept = rows.filter((r) => !(isObj(r) && (g(r, "ioc_type") || g(r, "type")) === "email"));
      const block: Record<string, unknown> = { count: kept.length, indicators: kept.slice(0, 50).map(compactIoc) };
      if (kept.length < rows.length) {
        block.note = "email-type indicators are omitted from agent responses; retrieve them via the API IOC export";
      }
      out.iocs = block;
    }
    // Attack flow and hunting queries (Starter plan). A plan refusal or "not built yet"
    // becomes a note on that key so the rest of the record still comes back.
    const cid = String(g(body, "cluster_id") || ident);
    if (a.include_attack_flow) {
      try {
        const [flow, c3] = await this.client.get(`/threats/${pyQuote(cid)}/attack-flow`);
        cost += c3;
        out.attack_flow = compactAttackFlow(flow);
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        cost += e.cost;
        out.attack_flow = { note: e.toText() };
      }
    }
    if (a.include_hunt_queries) {
      try {
        const [hunt, c4] = await this.client.get(`/threats/${pyQuote(cid)}/hunt-queries`);
        cost += c4;
        out.hunt_queries = arr(isObj(hunt) ? hunt.queries : null).filter(isObj).map((q: any) => {
          const r: Record<string, unknown> = {};
          for (const k of ["purpose", "sigma", "kql", "spl"]) if (q[k]) r[k] = q[k];
          return r;
        });
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        cost += e.cost;
        out.hunt_queries = { note: e.toText() };
      }
    }
    return [out, cost];
  }

  async tool_leak_site_victims(a: { days: number; sector?: string; group?: string; country?: string; victim?: string; limit: number }): Promise<ToolResult> {
    const country = a.country ? a.country.toUpperCase() : null;
    const params = { days: a.days, limit: a.victim ? 100 : a.limit, group: a.group ?? null, country, sector: a.sector ?? null, victim: a.victim ?? null };
    let [body, cost] = await this.client.get("/darkweb/ransomware/victims", params);
    let rows = arr(body.victims).filter(isObj);
    if (a.victim) {
      const needle = a.victim.toLowerCase();
      rows = rows.filter((v) => `${g(v, "name") || ""} ${g(v, "website") || ""}`.toLowerCase().includes(needle));
    }
    const facetParams: Record<string, unknown> = { days: a.days };
    if (a.group) facetParams.group = a.group;
    if (country) facetParams.country = country;
    if (a.sector) facetParams.sector = a.sector;
    const [facets, c2] = await this.client.get("/darkweb/ransomware/victims/facets", facetParams);
    cost += c2;
    const tally = (key: string, n: number) => arr(facets[key]).slice(0, n).filter(isObj).map((f) => ({ value: g(f, "value"), count: g(f, "count") }));
    const byGroup = tally("groups", 12).map((f) => ({ group: f.value, count: f.count, url: this.shape.groupUrl(String(f.value)) }));
    const windowTotal = arr(facets.groups).filter(isObj).reduce((s, f) => s + (parseInt(String(g(f, "count") || 0), 10) || 0), 0);
    const filters: Record<string, unknown> = {};
    for (const [k, v] of Object.entries({ sector: a.sector, group: a.group, country, victim: a.victim })) if (v) filters[k] = v;
    const lb = g(body, "lookback_days");
    return [{
      days: lb && Number(lb) < a.days ? lb : a.days,
      filters,
      window_total_listings: windowTotal,
      by_group: byGroup,
      by_sector: tally("sectors", 10),
      by_country: tally("countries", 8),
      listings_count: Math.min(rows.length, a.limit),
      listings: rows.slice(0, a.limit).map((v) => this.shape.victim(v)),
      note: "Listings are claims by the groups, not confirmed breaches. The tally covers every listing in the window " +
        "that matches the group, country and sector filters (the victim filter applies to the listings only); " +
        "the listings are the newest that match all the filters.",
    }, cost];
  }

  async tool_lookup_entity(a: { name: string; entity_type?: string }): Promise<ToolResult> {
    const name = a.name.trim();
    const entityType = a.entity_type ?? null;
    let [body, cost] = await this.client.get("/entities/search", { q: name, entity_type: entityType, limit: 5 });
    const hits = arr(body.entities).filter((h) => isObj(h) && h.entity_value);
    if (!hits.length) {
      return [{ found: false, name, entity_type: entityType,
        message: `no entity in the corpus matches '${name}'` + (entityType ? ` of type ${entityType}` : "") }, cost];
    }
    const top = hits[0];
    const etype = String(g(top, "entity_type") || entityType || "");
    const evalue = String(top.entity_value);
    const [detail, c2] = await this.client.get(`/entities/${pyQuote(etype)}/${pyQuote(evalue)}`);
    cost += c2;
    const ent = isObj(detail.entity) ? detail.entity : {};
    const co = normaliseEntities(g(detail, "co_entities"));
    return [{
      found: true,
      entity: {
        type: etype,
        value: g(ent, "entity_value") || evalue,
        mentions: g(ent, "frequency") !== null ? g(ent, "frequency") : g(top, "article_count"),
        cluster_count: g(top, "cluster_count"),
        article_count: g(top, "article_count"),
        first_seen: dateOnly(g(ent, "first_seen")),
        last_seen: dateOnly(g(ent, "last_seen")),
        url: this.shape.entityUrl(etype, g(ent, "entity_value") || evalue),
      },
      aliases: arr(detail.aliases).slice(0, 10),
      recent_clusters: arr(detail.clusters).slice(0, 5).filter(isObj).map((c) => this.shape.clusterBrief(c)),
      recent_articles: arr(detail.articles).slice(0, 5).filter(isObj).map((x) => ({
        date: dateOnly(g(x, "pub_date")), source: g(x, "source"), title: g(x, "title"), url: g(x, "url") })),
      related: pickTypes(co, 6),
      totals: { clusters: g(detail, "clusters_total"), articles: g(detail, "articles_total") },
      other_matches: hits.slice(1, 4).map((h) => ({ value: g(h, "entity_value"), type: g(h, "entity_type") })),
      lookback_days: g(detail, "lookback_days"),
    }, cost];
  }

  async tool_get_vulnerability(a: { cve_id?: string; cve_ids?: string[] }): Promise<ToolResult> {
    const wanted: string[] = [];
    for (let c of [...(a.cve_id ? [a.cve_id] : []), ...(a.cve_ids || [])]) {
      c = c.trim().toUpperCase();
      if (c && !wanted.includes(c)) wanted.push(c);
    }
    if (!wanted.length) throw new ToolInputError("give `cve_id` (one CVE) or `cve_ids` (up to 20)");
    if (wanted.length > MAX_BATCH_CVES) throw new ToolInputError(`at most ${MAX_BATCH_CVES} CVEs per call`);
    if (wanted.length === 1 && !truthy(a.cve_ids)) {
      const [body, cost] = await this.client.get(`/vulnerabilities/${pyQuote(wanted[0])}`);
      return [this.shape.cve(body, true), cost];
    }
    // Batch: same credits as single lookups, one tool call.
    let cost = 0;
    const found: Record<string, unknown>[] = [];
    const missing: string[] = [];
    let stopped: Record<string, unknown> = {};
    for (const [i, c] of wanted.entries()) {
      let body: any, c1: number;
      try {
        [body, c1] = await this.client.get(`/vulnerabilities/${pyQuote(c)}`);
      } catch (e) {
        if (e instanceof ApiError && e.status === 429 && i) {
          stopped = rateLimited(e, wanted.slice(i));
          break;
        }
        if (!(e instanceof ApiError) || e.status !== 404) throw e;
        cost += e.cost;
        missing.push(c);
        continue;
      }
      cost += c1;
      found.push({ ...this.shape.cve(body, false), affected: cpeProducts(g(body, "cpe_configurations")) });
    }
    return [{ requested: wanted.length, count: found.length, not_found: missing, ...stopped, cves: found }, cost];
  }

  async tool_exploited_vulnerabilities(a: { days: number; kev_only: boolean; has_exploit: boolean; severity?: string; vendor?: string; product?: string; limit: number }): Promise<ToolResult> {
    const params = { days: a.days, kev_only: a.kev_only ? "true" : "false", has_exploit: a.has_exploit ? "true" : "false",
      severity: a.severity ?? null, vendor: a.vendor ?? null, product: a.product ?? null, limit: a.limit };
    const [body, cost] = await this.client.get("/vulnerabilities", params);
    const filters: Record<string, unknown> = {};
    for (const [k, v] of Object.entries({ kev_only: a.kev_only, has_exploit: a.has_exploit, severity: a.severity, vendor: a.vendor, product: a.product })) if (v) filters[k] = v;
    const cves = arr(body.cves);
    return [{
      days: g(body, "days") || a.days,
      filters,
      total: g(body, "total"),
      count: cves.length,
      cves: cves.slice(0, a.limit).filter(isObj).map((c) => this.shape.cve(c, false)),
    }, cost];
  }

  async tool_trending_entities(a: { time_filter: string; entity_types?: string[]; limit: number }): Promise<ToolResult> {
    const [body, cost] = await this.client.get("/entities/trending", { time_filter: a.time_filter, limit: a.limit });
    const trending = isObj(body.trending) ? body.trending : {};
    const wanted = (a.entity_types || []).map((t) => t.trim()).filter((t) => t);
    const out: Record<string, unknown[]> = {};
    for (const etype of Object.keys(trending).sort()) {
      if (wanted.length && !wanted.includes(etype)) continue;
      if (!wanted.length && INDICATOR_TYPES.has(etype)) continue;
      const rows = arr(trending[etype]).filter((r) => isObj(r) && r.value);
      if (!rows.length) continue;
      out[etype] = rows.slice(0, a.limit).map((r) => ({ value: g(r, "value"), mentions: g(r, "frequency"), change_pct: g(r, "change"),
        is_new: Boolean(g(r, "is_new")), url: this.shape.entityUrl(etype, String(g(r, "value"))) }));
    }
    return [{ time_filter: g(body, "time_filter") || a.time_filter, entities: out }, cost];
  }

  async tool_api_budget(): Promise<ToolResult> {
    // GET /me costs nothing and answers on the hosted endpoint too, where
    // every request is a fresh session with no headers to report yet.
    let account: Record<string, unknown> = {};
    const last = (this.client.budget.snapshot() as any).last_error || {};
    if (this.client.hasKey && last.status !== 401) { // a rejected key gets nothing from /me either
      try {
        const [me] = await this.client.get("/me");
        if (isObj(me)) {
          const key = isObj(me.key) ? me.key : {};
          const credits = truthy(g(me, "credits")) ? me.credits : {};
          account = { plan: g(me, "tier"), rate_limit: g(me, "rate_limit"),
            credits_used_today: g(credits, "used_today"),
            credit_pack_balance: g(credits, "pack_balance"),
            scopes: g(key, "scopes"), request_costs: g(me, "request_costs") };
        }
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        account = {};
      }
    }
    const snap = this.client.budget.snapshot() as any;
    return [{
      key_configured: this.client.hasKey,
      key_source: this.client.keySource,
      api_base: this.client.base,
      ...(Object.keys(account).length ? { account } : {}),
      ...snap,
      advice: "Most reads cost 1 credit; search_everything 5; watch_hits, ransomware_trends and recent_iocs 3. " +
        "`scopes` shows which tools this key can use: my_alerts needs alerts:read, " +
        "list_customers needs mssp:read, saved feeds need feeds:read.",
    }, 0];
  }

  async tool_lookup_ioc(a: { indicators: string[]; limit: number }): Promise<ToolResult> {
    const limit = a.limit;
    const wanted: string[] = [];
    for (const raw of a.indicators) {
      const v = refang(String(raw));
      if (v && !wanted.includes(v)) wanted.push(v);
    }
    if (!wanted.length) throw new ToolInputError("give at least one indicator");
    if (wanted.length > MAX_BATCH_IOCS) throw new ToolInputError(`at most ${MAX_BATCH_IOCS} indicators per call`);
    let cost = 0;
    const rows: Record<string, unknown>[] = [];
    let stopped: Record<string, unknown> = {};
    for (const [i, v] of wanted.entries()) {
      const kind = guessIndicatorType(v);
      if (kind === "email") {
        rows.push({ indicator: v, type: kind, seen: null, note: "email addresses are not looked up through this server" });
        continue;
      }
      let body: any, c: number;
      try {
        [body, c] = await this.client.get("/iocs/lookup", { value: v, limit: Math.max(limit, 1) });
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 429 || !rows.some((r) => r.seen !== null)) throw e;
        stopped = rateLimited(e, wanted.slice(i));
        break;
      }
      cost += c;
      const clusters = arr(g(body, "clusters")).filter(isObj);
      const hit = clusters.find((x) => truthy(g(x, "matched_entity_type")));
      const row: Record<string, unknown> = {
        indicator: v,
        type: hit ? g(hit, "matched_entity_type") : kind,
        seen: clusters.length > 0,
        report_count: getd(body, "count", clusters.length),
        categories: arr(g(body, "categories")).slice(),
      };
      if (clusters.length) {
        row.reports = clusters.slice(0, limit).map((x) => ({
          title: g(x, "title"), date: dateOnly(g(x, "created_at")),
          threat_score: g(x, "threat_score"), confidence: g(x, "confidence"),
          matched_as: g(x, "matched_entity_value"), url: this.shape.clusterUrl(x),
        }));
      }
      rows.push(row);
    }
    const seen = rows.filter((r) => truthy(r.seen)).length;
    return [{
      checked: rows.length,
      seen,
      ...stopped,
      results: rows,
      note: "seen=true means threat reporting ThreatCluster tracks names this indicator (cite the report url). " +
        "seen=false means no tracked report names it; that is not a verdict that it is safe.",
    }, cost];
  }

  async tool_recent_iocs(a: { hours: number; types: string; category?: string; confidence: string; limit: number }): Promise<ToolResult> {
    const hours = a.hours ?? 24, types = a.types ?? "all", category = a.category ?? null;
    const confidence = a.confidence ?? "confirmed", limit = a.limit ?? 50;
    const [body, cost] = await this.client.get("/iocs/feed", { hours, types, category, confidence, format: "json" });
    const rows = arr(g(body, "iocs")).filter((r) => isObj(r) && (g(r, "type") || g(r, "ioc_type")) !== "email");
    const byType: Record<string, number> = {};
    for (const r of rows) {
      const t = pyStr(g(r, "type") || g(r, "ioc_type"));
      byType[t] = (byType[t] || 0) + 1;
    }
    const filters: Record<string, unknown> = {};
    for (const [k, v] of Object.entries({ types: types !== "all" ? types : null, category, confidence })) if (truthy(v)) filters[k] = v;
    return [{
      hours: g(body, "hours") || hours,
      filters,
      total: rows.length,
      by_type: byType,
      count: Math.min(rows.length, limit),
      indicators: rows.slice(0, limit).map((r) => ({
        type: g(r, "type") || g(r, "ioc_type"), value: g(r, "value"),
        confidence: g(r, "confidence"), categories: arr(g(r, "categories")).slice(),
        reason: trunc(g(r, "reason"), 240), first_seen: dateOnly(g(r, "first_seen")),
      })),
      note: "Use lookup_ioc on any value to get the reports that name it.",
    }, cost];
  }

  async tool_early_signals(a: { kind: string; time_filter: string; limit: number }): Promise<ToolResult> {
    const kind = a.kind ?? "early_warning", timeFilter = a.time_filter ?? "7d", limit = a.limit ?? 10;
    const path = kind === "early_warning" ? "/early-warning" : "/breaking";
    const [body, cost] = await this.client.get(path, { time_filter: timeFilter, limit });
    const rows = arr(g(body, "threats")).filter(isObj);
    return [{
      kind,
      time_filter: g(body, "time_filter") || timeFilter,
      count: rows.length,
      clusters: rows.slice(0, limit).map((c) => ({ ...this.shape.cluster(c, 300), sources_count: arr(g(c, "sources")).length })),
      note: "early_warning: disclosures seen in a single first-hand source (vendor advisory, researcher, " +
        "leak site) before wider coverage; treat as unconfirmed. breaking: stories several independent " +
        "sources covered within hours.",
    }, cost];
  }

  async tool_ransomware_group(a: { name: string; victims: number }): Promise<ToolResult> {
    const name = a.name.trim();
    const victims = a.victims ?? 10;
    const tries = [...new Set([name, name.toLowerCase(), name.toLowerCase().replace(/[\s\-_.]+/g, "")])];
    let body: any = null, cost = 0;
    let lastErr: ApiError | null = null;
    for (const t of tries) {
      try {
        const [b, c] = await this.client.get(`/darkweb/ransomware/group/${pyQuote(t)}`);
        body = b;
        cost += c;
        break;
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 404) throw e;
        cost += e.cost;
        lastErr = e;
      }
    }
    if (body === null) {
      return [{ found: false, name,
        message: `no ransomware leak-site group named '${name}' is tracked; try search_everything ` +
          "or lookup_entity for actors that do not run a leak site",
        ...(lastErr ? { api_message: lastErr.message } : {}) }, cost];
    }
    const ents = normaliseEntities(g(body, "entities"));
    const mirrors = arr(g(body, "mirrors")).filter(isObj);
    const recent = arr(g(body, "recent_victims")).filter((v) => isObj(v) && !truthy(g(v, "delisted")));
    const sectors = new Map<any, number>();
    const countries = new Map<any, number>();
    for (const v of recent) {
      if (truthy(g(v, "sector"))) sectors.set(v.sector, (sectors.get(v.sector) || 0) + 1);
      if (truthy(g(v, "country"))) countries.set(v.country, (countries.get(v.country) || 0) + 1);
    }
    const gname = pyStr(g(body, "name") || name);
    let lastChecked: string | null = null;
    for (const m of mirrors) {
      const x = g(m, "last_checked_at") || "";
      if (lastChecked === null || x > lastChecked) lastChecked = x;
    }
    return [{
      found: true,
      group: gname,
      active: g(body, "active"),
      first_seen: dateOnly(g(body, "first_seen")),
      last_post: dateOnly(g(body, "last_seen")),
      victim_count: g(body, "victim_count"),
      description: trunc(g(body, "corpus_description") || g(body, "description"), 900),
      tools: arr(g(body, "tools")).slice(0, 25),
      leak_site: { mirrors: mirrors.length, mirrors_up: mirrors.filter((m) => truthy(g(m, "alive"))).length,
        last_checked: dateOnly(lastChecked) },
      recent_sectors: [...sectors].map(([k, n]) => ({ sector: k, count: n })).sort((x, y) => y.count - x.count).slice(0, 8),
      recent_countries: [...countries].map(([k, n]) => ({ country: k, count: n })).sort((x, y) => y.count - x.count).slice(0, 8),
      industries_named: (ents.industry || []).slice(0, 12),
      recent_victims: recent.slice(0, victims).map((v) => this.shape.victim({ ...v, group: gname })),
      url: this.shape.groupUrl(gname),
      profile_url: this.shape.entityUrl("ransomware_group", gname),
      note: "Victims are claims posted by the group, not confirmed breaches.",
    }, cost];
  }

  async tool_ransomware_trends(a: { weeks: number; sector?: string; top_groups: number }): Promise<ToolResult> {
    const weeks = a.weeks ?? 12, sector = a.sector ?? null, topGroups = a.top_groups ?? 10;
    const [body, cost] = await this.client.get("/darkweb/trends", { weeks, heatmap_weeks: Math.min(weeks, 12),
      heatmap_top_n: topGroups, industry_days: weeks * 7, sector });
    const hm: any = isObj(g(body, "group_heatmap")) ? body.group_heatmap : {};
    const cells: any = isObj(g(hm, "cells")) ? hm.cells : {};
    const groups = arr(g(hm, "groups")).map((grp) => {
      const w = arr(g(cells, String(grp)));
      return { group: grp, weekly: w.slice(), total: w.reduce((s: number, x: unknown) => s + pyInt(x || 0), 0),
        url: this.shape.groupUrl(pyStr(grp)) };
    });
    const weekly = arr(g(body, "victims_weekly")).filter(isObj).map((w) => ({ week: g(w, "week"), victims: g(w, "count") }));
    // The API returns the current, unfinished week last, and can return one partial
    // week first (more entries than asked for). The change compares complete weeks only.
    let complete = weekly.length > weeks ? weekly.slice(weekly.length - weeks) : weekly.slice();
    const partial = weekly.length > 0 && pyStr(weekly[weekly.length - 1].week || "").slice(0, 10) === weekMonday(this.now());
    if (partial) complete = complete.slice(0, -1);
    const counts: number[] = complete.map((w) => w.victims || 0);
    const half = Math.floor(counts.length / 2);
    const sum = (xs: number[]) => xs.reduce((s, x) => s + x, 0);
    let change: number | null = null;
    if (half >= 2 && sum(counts.slice(0, half))) {
      change = pyRound(100 * (sum(counts.slice(half)) - sum(counts.slice(0, half))) / sum(counts.slice(0, half)));
    }
    return [{
      weeks,
      sector,
      victims_weekly: weekly,
      change_pct_second_half_vs_first: change,
      latest_week_partial: partial,
      top_industries: arr(g(body, "top_industries")).slice(0, 12).filter(isObj)
        .map((r) => ({ industry: g(r, "industry"), victims: g(r, "count") })),
      group_weeks: arr(g(hm, "weeks")).slice(),
      top_groups: groups.slice().sort((x, y) => y.total - x.total),
      note: "Counts are leak-site postings (claims). victims_weekly is as returned, so its latest week may be " +
        "partial (see latest_week_partial); the change compares complete weeks only.",
    }, cost];
  }

  async tool_related_entities(a: { name: string; entity_type?: string; related_types?: string[]; limit: number }): Promise<ToolResult> {
    const name = a.name.trim();
    const entityType = a.entity_type ?? null;
    const limit = a.limit ?? 15;
    let [found, cost] = await this.client.get("/entities/search", { q: name, entity_type: entityType, limit: 3 });
    const hits = arr(g(found, "entities")).filter((h) => isObj(h) && truthy(g(h, "entity_value")));
    if (!hits.length) {
      return [{ found: false, name, entity_type: entityType, message: `no entity in the corpus matches '${name}'` }, cost];
    }
    const etype = pyStr(g(hits[0], "entity_type") || entityType), evalue = pyStr(hits[0].entity_value);
    const [body, c2] = await this.client.get(`/entities/${pyQuote(etype)}/${pyQuote(evalue)}/related`, { limit: 50, sub: "true" });
    cost += c2;
    const wanted = new Set((a.related_types || []).map((t) => t.trim()).filter((t) => t));
    const rel = arr(g(body, "related")).filter((r) => isObj(r) && truthy(g(r, "entity_value"))
      && g(r, "entity_type") !== "email" && (!wanted.size || wanted.has(g(r, "entity_type"))));
    const grouped: Record<string, Record<string, unknown>[]> = {};
    for (const r of rel.slice(0, Math.max(limit, 1) * (wanted.size ? 1 : 3))) {
      const t = pyStr(g(r, "entity_type"));
      if ((grouped[t] || []).length >= limit) continue;
      (grouped[t] ||= []).push({ value: r.entity_value, shared_clusters: g(r, "shared_clusters"),
        url: this.shape.entityUrl(t, pyStr(r.entity_value)) });
    }
    const sortedWanted = [...wanted].sort();
    return [{
      found: true,
      entity: { type: etype, value: evalue, url: this.shape.entityUrl(etype, evalue) },
      related_types: sortedWanted.length ? sortedWanted : null,
      related: grouped,
      pairs: !wanted.size ? arr(g(body, "sub_relationships")).slice(0, 10).filter(isObj)
        .map((p) => ({ a: g(p, "source"), b: g(p, "target"), shared_clusters: g(p, "shared_clusters") })) : [],
      note: "Relations are co-occurrence in the same incident clusters, ranked by how many clusters share " +
        "both; they are leads to verify with get_threat, not attribution.",
    }, cost];
  }

  /** Saved feeds, or null when the key may not read them (401/403). */
  async _my_feeds(customerId: number | null): Promise<[Record<string, any>[] | null, number]> {
    let body: any, c: number;
    try {
      [body, c] = await this.client.get("/feeds", { mssp_customer_id: customerId });
    } catch (e) {
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) return [null, e.cost];
      throw e;
    }
    return [arr(g(body, "feeds")).filter(isObj), c];
  }

  async tool_my_feed(a: { feed?: string; time_filter: string; sort_by: string; keyword?: string; customer_id?: number; limit: number }): Promise<ToolResult> {
    const timeFilter = a.time_filter ?? "7d", sortBy = a.sort_by ?? "latest", keyword = a.keyword ?? null;
    const customerId = a.customer_id ?? null, limit = a.limit ?? 10;
    let [feeds, cost] = await this._my_feeds(customerId);
    const listed = (feeds || []).map((f) => ({ id: g(f, "id"), name: g(f, "name"), tracked_entities: g(f, "entity_count") }));
    const params: Record<string, unknown> = { time_filter: timeFilter, sort_by: sortBy, keyword, limit,
      mssp_customer_id: customerId, content_type: "threats" };
    let chosen: Record<string, any> | null = null;
    if (a.feed) {
      const needle = a.feed.trim().toLowerCase();
      if (feeds === null) {
        throw new ToolInputError("this key cannot read saved feeds (feeds:read scope); " +
          "call my_feed without `feed` for the account's own watch feed");
      }
      chosen = feeds.find((f) => pyStr(g(f, "id")).toLowerCase() === needle)
        || feeds.find((f) => pyStr(g(f, "name") || "").toLowerCase() === needle)
        || feeds.find((f) => pyStr(g(f, "name") || "").toLowerCase().includes(needle))
        || null;
      if (chosen === null) {
        throw new ToolInputError(`no saved feed matches '${a.feed}'. Saved feeds: `
          + (feeds.map((f) => pyStr(g(f, "name"))).join(", ") || "none"));
      }
      params.feed_type = "custom";
      params.feed_id = g(chosen, "id");
    } else {
      params.feed_type = "my_feed";
    }
    const [body, c] = await this.client.get("/feed", params);
    cost += c;
    const src = truthy(g(body, "items")) ? body.items : truthy(g(body, "threats")) ? body.threats : [];
    const rows = arr(src).filter((r) => isObj(r) && truthy(g(r, "cluster_id")));
    const out: Record<string, unknown> = {
      feed: chosen ? g(chosen, "name") : "watch feed (the account's watched topics)",
      customer_id: customerId,
      time_filter: g(body, "time_filter") || timeFilter,
      sort_by: sortBy,
      total: g(body, "total"),
      count: rows.slice(0, limit).length,
      clusters: rows.slice(0, limit).map((r) => this.shape.cluster(r, 300)),
      saved_feeds: feeds !== null ? listed : null,
    };
    if (!rows.length && !chosen) {
      out.note = "Nothing matched the account's watched topics in this window. Watches are set at " +
        `${this.shape.site}/settings; or pass \`feed\` to read a saved feed.`;
    }
    return [out, cost];
  }

  async tool_my_alerts(a: { state: string; days: number; customer_id?: number; limit: number; resolve: number }): Promise<ToolResult> {
    const state = a.state ?? "any", days = a.days ?? 7, customerId = a.customer_id ?? null;
    const limit = a.limit ?? 20, resolve = a.resolve ?? 5;
    // Day granularity (00:00 UTC, `days` days back), as the Python package sends it.
    const since = new Date(Date.now() - days * 86400 * 1000).toISOString().slice(0, 10) + "T00:00:00Z";
    let [body, cost] = await this.client.get("/alerts", { state: state === "any" ? null : state, limit: 200,
      since, mssp_customer_id: customerId });
    const rows = arr(g(body, "alerts")).filter(isObj);
    const byRule = new Map<string, number>();
    for (const x of rows) byRule.set(pyStr(g(x, "rule_name")), (byRule.get(pyStr(g(x, "rule_name"))) || 0) + 1);
    const UUIDISH = /^[0-9a-fA-F-]{32,36}$/;
    const titles = new Map<string, Record<string, unknown>>();
    const refs: string[] = [];
    for (const x of rows) {
      const ref = pyStr(g(x, "entity_ref") || "");
      if (UUIDISH.test(ref) && !refs.includes(ref)) refs.push(ref);
    }
    for (const ref of refs.slice(0, resolve)) {
      try {
        const [c, c1] = await this.client.get(`/threats/${pyQuote(ref)}`);
        cost += c1;
        titles.set(ref, { title: g(c, "ai_title") || g(c, "title"), threat_score: g(c, "threat_score"),
          url: this.shape.clusterUrl(c) });
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        cost += e.cost;
        if (e.status !== 403 && e.status !== 404) throw e;
      }
    }
    const target = (x: Record<string, any>): Record<string, unknown> => {
      const ref = pyStr(g(x, "entity_ref") || "");
      if (ref.toUpperCase().startsWith("CVE-")) return { type: "cve", id: ref.toUpperCase(), url: this.shape.cveUrl(ref) };
      if (titles.has(ref)) return { type: "cluster", id: ref, ...titles.get(ref) };
      if (UUIDISH.test(ref)) return { type: "cluster", id: ref, url: this.shape.clusterUrl({ cluster_id: ref }) };
      return { type: g(x, "rule_source") || "other", id: ref };
    };
    return [{
      days,
      state,
      customer_id: customerId,
      total: rows.length,
      total_capped: rows.length >= 200,
      open: rows.filter((x) => g(x, "disposition") === null || g(x, "disposition") === "open").length,
      by_rule: [...byRule].map(([k, n]) => ({ rule: k, count: n })).sort((x, y) => y.count - x.count).slice(0, 10),
      count: Math.min(rows.length, limit),
      alerts: rows.slice(0, limit).map((x) => ({
        rule: g(x, "rule_name"), fired_at: g(x, "triggered_at"),
        state: g(x, "disposition") || "open", customer_id: g(x, "mssp_customer_id"),
        target: target(x),
      })),
    }, cost];
  }

  async tool_watch_hits(a: { keywords: string[]; limit: number }): Promise<ToolResult> {
    const limit = a.limit ?? 10;
    const terms: string[] = [];
    for (let k of a.keywords) {
      k = String(k).trim();
      if (k && !terms.map((t) => t.toLowerCase()).includes(k.toLowerCase())) terms.push(k);
    }
    if (!terms.length) throw new ToolInputError("give at least one keyword (a company name, brand or domain)");
    const [body, cost] = await this.client.get("/darkweb/keyword-hits", { keywords: terms.slice(0, 10).join(","), per_bucket_limit: limit });
    const hits: any = isObj(g(body, "hits")) ? body.hits : {};
    const victims = arr(g(hits, "victims")).filter(isObj);
    const groups = arr(g(hits, "groups")).filter(isObj);
    return [{
      keywords: terms.slice(0, 10),
      total: getd(body, "total", victims.length + groups.length),
      victims: victims.slice(0, limit).map((v) => this.shape.victim(v)),
      groups: groups.slice(0, limit).map((x) => ({ group: g(x, "name") || g(x, "group_name"),
        url: this.shape.groupUrl(pyStr(g(x, "name") || g(x, "group_name") || "")) })),
      note: "Substring matches on ransomware leak-site victim names and group names. A match is a claim by a " +
        "group and may be a different organisation with a similar name: check the victim page.",
    }, cost];
  }

  async tool_list_customers(a: { search?: string; limit: number }): Promise<ToolResult> {
    const limit = a.limit ?? 25;
    const [body, cost] = await this.client.get("/mssp/customers", { search: a.search ?? null, limit });
    const rows = arr(g(body, "customers")).filter(isObj);
    return [{
      total: getd(body, "total", rows.length),
      customers: rows.slice(0, limit).map((r) => ({ customer_id: g(r, "id"), name: g(r, "name"), domain: g(r, "domain"),
        sector: g(r, "sector"), country: g(r, "country"), active: g(r, "is_active") })),
      note: "Pass customer_id to my_feed or my_alerts to work inside one customer's scope.",
    }, cost];
  }

  // -- write tools (v0.4.0) -------------------------------------------------------
  // Watches, alert rules and saved feeds created from chat. Every one acts on
  // the caller's own account (or one of its managed customers) and nothing
  // else; deletes take an exact id or topic. Clients see readOnlyHint=false.

  async tool_manage_watches(a: { add?: string[]; remove?: string[]; customer_id?: number }): Promise<ToolResult> {
    const customerId = a.customer_id ?? null;
    let [cur, cost] = await this.client.get("/keywords", { mssp_customer_id: customerId });
    let rows: Array<{ topic: unknown; type: unknown; active: unknown }> = arr(g(cur, "keywords"))
      .filter((r) => isObj(r) && truthy(g(r, "keyword")))
      .map((r) => ({ topic: g(r, "keyword"), type: g(r, "entity_type"), active: getd(r, "is_active", true) }));
    const report: Record<string, string[]> = { added: [], paused: [], already_watched: [], removed: [], not_watched: [] };
    for (const kw of (a.add || []).filter((x) => x && x.trim()).map((x) => x.trim()).slice(0, 25)) {
      if (rows.some((r) => pyStr(r.topic).toLowerCase() === kw.toLowerCase())) {
        report.already_watched.push(kw);
        continue;
      }
      const [body, c] = await this.client.send("POST", "/keywords", null, { keyword: kw, mssp_customer_id: customerId });
      cost += c;
      const paused = truthy(g(body, "paused"));
      report[paused ? "paused" : "added"].push(kw);
      rows.push({ topic: kw, type: null, active: !paused });
    }
    for (const kw of (a.remove || []).filter((x) => x && x.trim()).map((x) => x.trim())) {
      try {
        const [, c] = await this.client.send("DELETE", `/keywords/${pyQuote(kw)}`, { mssp_customer_id: customerId });
        cost += c;
        report.removed.push(kw);
        rows = rows.filter((r) => pyStr(r.topic).toLowerCase() !== kw.toLowerCase());
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 404) throw e;
        cost += e.cost;
        report.not_watched.push(kw);
      }
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(report)) if (v.length) out[k] = v;
    Object.assign(out, {
      customer_id: customerId,
      watching: rows,
      active_count: rows.filter((r) => truthy(r.active)).length,
      note: "Watched topics drive my_feed, the daily digest and the account's feed alerts. " +
        "A paused topic is saved but over the plan's cap, so it does not match until there is room.",
    });
    return [out, cost];
  }

  async _preview(path: string, ruleId: string, kind: string): Promise<[Record<string, unknown>, number]> {
    let pv: any, c: number;
    try {
      [pv, c] = await this.client.send("POST", `${path}/${pyQuote(ruleId)}/test`);
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      return [{ error: e.message }, e.cost];
    }
    if (kind === "stories") {
      const rows = arr(g(pv, "matching_clusters")).filter(isObj);
      return [{ window_days: g(pv, "window_days"), would_have_matched: g(pv, "total_matches"),
        examples: rows.slice(0, 5).map((m) => ({ title: g(m, "title"), threat_score: g(m, "threat_score"),
          date: dateOnly(g(m, "created_at")),
          url: this.shape.clusterUrl({ cluster_id: g(m, "cluster_id") }) })) }, c];
    }
    const rows = arr(g(pv, "matches")).filter(isObj);
    return [{ window_days: g(pv, "preview_window_days"), would_have_matched: g(pv, "match_count"),
      examples: rows.slice(0, 5).map((m) => ({ cve_id: g(m, "cve_id"), cvss: cvssOf(m)[0].score, cvss_version: cvssOf(m)[0].version, in_kev: g(m, "in_kev"),
        has_exploit: g(m, "has_exploit"), url: this.shape.cveUrl(String(g(m, "cve_id") || "")) })) }, c];
  }

  async tool_create_alert_rule(a: { name: string; companies?: string[]; products?: string[]; actors?: string[];
    ransomware_groups?: string[]; malware?: string[]; attack_types?: string[]; countries?: string[]; industries?: string[];
    keywords?: string[]; match: string; email: boolean; customer_id?: number }): Promise<ToolResult> {
    const match = a.match ?? "any", email = a.email ?? true, customerId = a.customer_id ?? null;
    const conditions: Array<{ entity_type: string; entity_value: string; match_type: string }> = [];
    const groups: Array<[string, string[] | undefined, string]> = [["company", a.companies, "exact"], ["product", a.products, "exact"],
      ["apt_group", a.actors, "exact"], ["ransomware_group", a.ransomware_groups, "exact"],
      ["malware", a.malware, "exact"], ["attack_type", a.attack_types, "exact"],
      ["country", a.countries, "exact"], ["industry", a.industries, "exact"],
      ["custom", a.keywords, "contains"]];
    for (const [etype, vals, how] of groups) {
      for (const v of vals || []) {
        if (v && v.trim()) conditions.push({ entity_type: etype, entity_value: v.trim(), match_type: how });
      }
    }
    if (!conditions.length) {
      throw new ToolInputError("give at least one thing to match: companies, products, actors, ransomware_groups, " +
        "malware, attack_types, countries, industries or keywords");
    }
    let [body, cost] = await this.client.send("POST", "/alert-rules", null, {
      name: Array.from(a.name.trim()).slice(0, 100).join(""), logic_operator: match === "all" ? "AND" : "OR",
      conditions: conditions.slice(0, 50), notify_email: email, notify_webhook: true,
      mssp_customer_id: customerId });
    const rule: any = isObj(g(body, "rule")) ? body.rule : {};
    const rid = pyStrOrEmpty(g(rule, "rule_uuid") || g(rule, "uuid") || "");
    const [preview, c] = rid ? await this._preview("/alert-rules", rid, "stories") : [{}, 0];
    cost += c;
    return [{
      created: true, rule_id: rid, kind: "stories", name: g(rule, "name") || a.name,
      match, conditions: conditions.slice(0, 50).map((x) => ({ type: x.entity_type, value: x.entity_value })),
      delivery: { in_app: true, email, webhooks: "every active webhook on the account" },
      customer_id: customerId,
      preview,
      note: "It fires on new incidents from now on. my_rules lists it; delete_rule removes it.",
    }, cost];
  }

  async tool_create_cve_alert(a: { name: string; vendors?: string[]; products?: string[]; keywords?: string[];
    min_severity?: string; cvss_min?: number; epss_percentile_min?: number; kev_only: boolean; exploit_only: boolean;
    ransomware_only: boolean; email: boolean; customer_id?: number }): Promise<ToolResult> {
    const email = a.email ?? true, customerId = a.customer_id ?? null;
    const levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
    const payload: Record<string, unknown> = { name: Array.from(a.name.trim()).slice(0, 100).join(""), match_logic: "AND",
      notify_email: email, notify_webhook: true, notify_inapp: true, mssp_customer_id: customerId };
    for (const [k, v] of [["vendors", a.vendors], ["products", a.products], ["keywords", a.keywords]] as Array<[string, string[] | undefined]>) {
      const vv = (v || []).filter((x) => x && x.trim()).map((x) => x.trim());
      if (vv.length) payload[k] = vv;
    }
    if (a.min_severity) {
      const i = levels.indexOf(a.min_severity.toUpperCase());
      if (i < 0) throw new Error(`'${a.min_severity.toUpperCase()}' is not in list`);
      payload.severity = levels.slice(i);
    }
    if (a.cvss_min) payload.cvss_min = a.cvss_min;
    // Python: round(epss_percentile_min / 100, 2)
    if (a.epss_percentile_min) payload.epss_percentile_min = pyRound2(a.epss_percentile_min / 100);
    if (a.kev_only) payload.require_kev = true;
    if (a.exploit_only) payload.require_exploit = true;
    if (a.ransomware_only) payload.ransomware_use = ["Known"];
    if (!["vendors", "products", "keywords", "severity", "cvss_min", "epss_percentile_min", "require_kev", "require_exploit",
      "ransomware_use"].some((k) => k in payload)) {
      throw new ToolInputError("give at least one filter: vendors, products, keywords, min_severity, cvss_min, " +
        "epss_percentile_min, kev_only, exploit_only or ransomware_only");
    }
    let [body, cost] = await this.client.send("POST", "/cve-alerts", null, payload);
    const rule: any = isObj(g(body, "rule")) ? body.rule : {};
    const rid = pyStrOrEmpty(g(rule, "rule_uuid") || g(rule, "uuid") || "");
    const [preview, c] = rid ? await this._preview("/cve-alerts", rid, "cves") : [{}, 0];
    cost += c;
    const skip = new Set(["name", "match_logic", "notify_email", "notify_webhook", "notify_inapp", "mssp_customer_id"]);
    const filters: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(payload)) if (!skip.has(k)) filters[k] = v;
    return [{
      created: true, rule_id: rid, kind: "cves", name: g(rule, "name") || a.name,
      filters, delivery: { in_app: true, email, webhooks: "every active webhook on the account" },
      customer_id: customerId, preview,
      note: "Every filter set must match. It fires on new and updated CVEs from now on. my_rules lists it; delete_rule removes it.",
    }, cost];
  }

  async tool_my_rules(a: { customer_id?: number }): Promise<ToolResult> {
    const customerId = a.customer_id ?? null;
    let cost = 0;
    const rules: Record<string, any>[] = [];
    for (const [path, kind] of [["/alert-rules", "stories"], ["/cve-alerts", "cves"]]) {
      const [body, c] = await this.client.get(path, { mssp_customer_id: customerId });
      cost += c;
      for (const r of arr(g(body, "rules"))) {
        if (!isObj(r)) continue;
        rules.push({ rule_id: g(r, "rule_uuid") || g(r, "uuid"), kind, name: g(r, "name"),
          active: g(r, "is_active"), follows_feed: g(r, "source_feed_id") !== null,
          conditions: kind === "stories" ? g(r, "conditions") : null,
          created: dateOnly(g(r, "created_at")) });
      }
    }
    for (const r of rules) {
      if (r.conditions === null) delete r.conditions;
      else r.conditions = arr(r.conditions).filter(isObj).map((c) => ({ type: g(c, "entity_type"), value: g(c, "entity_value") })).slice(0, 20);
    }
    return [{ customer_id: customerId, count: rules.length, rules }, cost];
  }

  async tool_delete_rule(a: { rule_id: string; kind?: string }): Promise<ToolResult> {
    const rid = a.rule_id.trim();
    const table: Record<string, string[]> = { stories: ["/alert-rules"], cves: ["/cve-alerts"] };
    const paths = table[a.kind || ""] || ["/alert-rules", "/cve-alerts"];
    let cost = 0;
    for (const path of paths) {
      try {
        const [, c] = await this.client.send("DELETE", `${path}/${pyQuote(rid)}`);
        cost += c;
        return [{ deleted: true, rule_id: rid, kind: path === "/alert-rules" ? "stories" : "cves",
          note: "Alerts it already sent stay in my_alerts." }, cost];
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 404) throw e;
        cost += e.cost;
      }
    }
    throw new ToolInputError(`no rule with id '${rid}' on this account; my_rules lists the ids`);
  }

  async tool_create_feed(a: { name: string; keywords: string[]; description?: string; customer_id?: number }): Promise<ToolResult> {
    const customerId = a.customer_id ?? null;
    const kws = a.keywords.filter((k) => k && k.trim()).map((k) => k.trim());
    if (!kws.length) throw new ToolInputError("give at least one keyword");
    const [body, cost] = await this.client.send("POST", "/feeds", null, { name: Array.from(a.name.trim()).slice(0, 100).join(""),
      keywords: kws.slice(0, 50), description: a.description ?? null, mssp_customer_id: customerId });
    return [{ created: true, feed_id: g(body, "feed_id"), name: g(body, "name") || a.name,
      keywords_added: g(body, "keywords_added"), customer_id: customerId,
      note: `Read it with my_feed (feed="${pyStr(g(body, "name") || a.name)}").` }, cost];
  }

  async tool_daily_brief(a: { period: string; country?: string; sector?: string; include_watch_feed: boolean }): Promise<ToolResult> {
    const period = a.period ?? "24h", sector = a.sector ?? null;
    const country = a.country ? a.country.toUpperCase() : null;
    const includeWatch = a.include_watch_feed ?? true;
    const days = period === "24h" ? 1 : 7;
    let cost = 0;
    let c: number;
    let top: any, early: any, kev: any, facets: any, vic: any;
    [top, c] = await this.client.get("/threats", { time_filter: period, limit: 8, sort_by: "trending" });
    cost += c;
    [early, c] = await this.client.get("/early-warning", { time_filter: period, limit: 5 });
    cost += c;
    [kev, c] = await this.client.get("/vulnerabilities", { days: Math.max(days, 2), kev_only: "true", limit: 10 });
    cost += c;
    const facetParams: Record<string, unknown> = { days };
    if (country) facetParams.country = country;
    if (sector) facetParams.sector = sector;
    [facets, c] = await this.client.get("/darkweb/ransomware/victims/facets", facetParams);
    cost += c;
    [vic, c] = await this.client.get("/darkweb/ransomware/victims", { days, limit: 10, country, sector });
    cost += c;
    let watch: Record<string, unknown>[] | null = null;
    if (includeWatch) {
      try {
        const [f, c3] = await this.client.get("/feed", { feed_type: "my_feed", time_filter: period, limit: 5,
          sort_by: "latest", content_type: "threats" });
        cost += c3;
        const src = truthy(g(f, "items")) ? f.items : truthy(g(f, "threats")) ? f.threats : [];
        watch = arr(src).slice(0, 5).filter((r) => isObj(r) && truthy(g(r, "cluster_id"))).map((r) => this.shape.clusterBrief(r));
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        cost += e.cost;
        watch = null;
      }
    }
    const groups = arr(g(facets, "groups")).slice(0, 6).filter(isObj)
      .map((x) => ({ group: g(x, "value"), victims: g(x, "count"), url: this.shape.groupUrl(pyStr(g(x, "value"))) }));
    const filters: Record<string, unknown> = {};
    for (const [k, v] of Object.entries({ country, sector })) if (truthy(v)) filters[k] = v;
    return [{
      period,
      top_stories: arr(g(top, "threats")).slice(0, 8).filter(isObj).map((r) => this.shape.cluster(r, 220)),
      early_warning: arr(g(early, "threats")).slice(0, 5).filter(isObj).map((r) => this.shape.clusterBrief(r)),
      kev_added: arr(g(kev, "cves")).slice(0, 10).filter(isObj).map((r) => this.shape.cve(r, false)),
      ransomware: {
        listings_in_period: arr(g(facets, "groups")).filter(isObj).reduce((s, x) => s + pyInt(g(x, "count") || 0), 0),
        most_active_groups: groups,
        filters,
        newest_listings: arr(g(vic, "victims")).slice(0, 10).filter(isObj).map((v) => this.shape.victim(v)),
      },
      ...(watch !== null ? { watch_feed: watch } : {}),
      note: "Leak-site listings are claims. Use get_threat on the stories that matter before summarising them.",
    }, cost];
  }
}

export function renderPrompt(spec: PromptSpec, args: Record<string, string> | undefined): string {
  const now = new Date();
  const weekday = now.toLocaleDateString("en-GB", { weekday: "long", timeZone: "UTC" });
  const day = String(now.getUTCDate()).padStart(2, "0");
  const month = now.toLocaleDateString("en-GB", { month: "long", timeZone: "UTC" });
  const today = `${weekday} ${day} ${month} ${now.getUTCFullYear()} (UTC)`;
  const a: Record<string, unknown> = args || {};
  const q = a.question !== undefined && a.question !== null ? String(a.question).trim() : "";
  const block = q ? `\n\nQuestion: ${q}` : "";
  let text = spec.template.split("{today}").join(today).split("{question_block}").join(block);
  for (const arg of spec.arguments || []) {
    const v = a[arg.name];
    text = text.split("{" + arg.name + "}").join(v !== null && v !== undefined && v !== "" ? String(v).trim() : (arg.fallback || "not given"));
  }
  return text;
}
