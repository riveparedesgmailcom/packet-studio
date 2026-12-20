import type { Beat, Confidence, Device, DeviceKind, Diagram, Scenario } from "../types.ts";
import { buildAnimatedScenario } from "./animate.ts";

export const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;

export type IntelState =
  | "published-reviewed"
  | "published-partial"
  | "awaiting-enrichment"
  | "reserved"
  | "rejected"
  | "not-found"
  | "source-unavailable";

export type SourceId =
  | "nvd"
  | "cveawg"
  | "cvelist"
  | "redhat"
  | "ubuntu"
  | "ghsa"
  | "msrc"
  | "cisco";

export type ComponentId =
  | "client"
  | "router"
  | "firewall"
  | "switch"
  | "load-balancer"
  | "reverse-proxy"
  | "app-server"
  | "database"
  | "cloud"
  | "identity"
  | "dns"
  | "process"
  | "memory"
  | "os-boundary"
  | "filesystem"
  | "permissions"
  | "session"
  | "authz"
  | "validation"
  | "dependency"
  | "container"
  | "trust-boundary"
  | "utilization"
  | "monitoring";

export const COMPONENT_IDS: readonly ComponentId[] = [
  "client",
  "router",
  "firewall",
  "switch",
  "load-balancer",
  "reverse-proxy",
  "app-server",
  "database",
  "cloud",
  "identity",
  "dns",
  "process",
  "memory",
  "os-boundary",
  "filesystem",
  "permissions",
  "session",
  "authz",
  "validation",
  "dependency",
  "container",
  "trust-boundary",
  "utilization",
  "monitoring",
];

const KIND: Record<ComponentId, DeviceKind> = {
  client: "client",
  router: "router",
  firewall: "firewall",
  switch: "router",
  "load-balancer": "router",
  "reverse-proxy": "router",
  "app-server": "server",
  database: "database",
  cloud: "cloud",
  identity: "directory",
  dns: "dns",
  process: "process",
  memory: "process",
  "os-boundary": "process",
  filesystem: "file",
  permissions: "directory",
  session: "api",
  authz: "firewall",
  validation: "api",
  dependency: "dependency",
  container: "container",
  "trust-boundary": "firewall",
  utilization: "process",
  monitoring: "server",
};

const ORDER: ComponentId[] = [...COMPONENT_IDS];

export interface PartialFacts {
  stateHint?: "published" | "reserved" | "rejected";
  nvdStatus?: string;
  title?: string;
  description?: string;
  published?: string;
  modified?: string;
  products: string[];
  ecosystem?: string;
  affected?: string;
  fixed?: string;
  cwes: string[];
  cvss?: string;
  severity?: string;
  vector?: string;
  remediation?: string;
  references: { url: string; source: string }[];
  kev?: boolean;
}

export interface SourceHit {
  id: SourceId;
  status: "ok" | "not-found" | "unavailable" | "skipped";
  http?: number;
  reason?: string;
  facts?: PartialFacts;
}

export interface Evidence {
  id: string;
  state: IntelState;
  title: string;
  description: string;
  published?: string;
  modified?: string;
  products: string[];
  affected?: string;
  fixed?: string;
  cwes: string[];
  cvss?: string;
  severity?: string;
  vector?: string;
  impacts: Array<"confidentiality" | "integrity" | "availability">;
  remediation?: string;
  references: { url: string; source: string }[];
  kev: boolean | "unknown";
  confidence: Confidence;
  notes: string[];
  sources: { id: string; status: string; reason?: string }[];
  completeness: "full" | "partial" | "empty";
  visualization: "architecture" | "information";
  patch: "yes" | "unknown";
  components: ComponentId[];
}

export interface LessonHistory {
  fingerprint: string;
  checkedAt: string;
  state: IntelState;
  cvss?: string;
  product?: string;
}

export interface IntelLesson {
  evidence: Evidence;
  scenario: Scenario;
  checkedAt: string;
  fingerprint: string;
  history: LessonHistory[];
}

const INSTRUCTION =
  /ignore (all |any )?(previous|prior) instructions|disregard (the )?(above|previous|rules)|system prompt|\byou are now\b|do not follow the (previous|system)/i;

/** Drop code fences, markup, and lines that try to instruct the reader. */
export function stripInstructions(input: string): string {
  const noCode = input.replace(/```[\s\S]*?```/g, " ");
  const kept = noCode.split(/\n+/).filter((line) => !INSTRUCTION.test(line));
  return kept
    .join(" ")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function excerpt(text: string, max = 420): string {
  const clean = stripInstructions(text);
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max - 1)}…`;
}

function asRecord(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  return body as Record<string, unknown>;
}

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function pushRef(list: { url: string; source: string }[], url: unknown, source: string) {
  const href = text(url);
  if (!href.startsWith("http")) return;
  if (list.some((item) => item.url === href)) return;
  list.push({ url: href, source });
}

export function extractRemediation(input: string): string | undefined {
  const clean = stripInstructions(input).replace(/`/g, "");
  const match = clean.match(/\b(?:upgrade|update) to .+?(?=\.\s|\.$|$)/i) ?? clean.match(/\bfixed in .+?(?=\.\s|\.$|$)/i);
  return match?.[0]?.trim();
}

export function impactsFromVector(vector?: string): Evidence["impacts"] {
  if (!vector) return [];
  const impacts: Evidence["impacts"] = [];
  const confidentiality = vector.match(/\/V?C:([NLH])\b/);
  const integrity = vector.match(/\/V?I:([NLH])\b/);
  const availability = vector.match(/\/V?A:([NLH])\b/);
  if (confidentiality && confidentiality[1] !== "N") impacts.push("confidentiality");
  if (integrity && integrity[1] !== "N") impacts.push("integrity");
  if (availability && availability[1] !== "N") impacts.push("availability");
  return impacts;
}

function cweList(values: unknown[]): string[] {
  const found = new Set<string>();
  const walk = (value: unknown) => {
    if (typeof value === "string") {
      const match = value.match(/CWE-\d+/gi) ?? [];
      match.forEach((item) => found.add(item.toUpperCase()));
      return;
    }
    if (Array.isArray(value)) {
      value.forEach(walk);
      return;
    }
    const record = asRecord(value);
    if (!record) return;
    Object.values(record).forEach(walk);
  };
  values.forEach(walk);
  return [...found].filter((item) => item !== "CWE-0");
}

function emptyFacts(): PartialFacts {
  return { products: [], cwes: [], references: [] };
}

export function factsFromCveRecord(body: unknown): PartialFacts | null {
  const root = asRecord(body);
  const meta = asRecord(root?.cveMetadata);
  const cveId = text(meta?.cveId);
  if (!root || !meta || !CVE_RE.test(cveId)) return null;
  const state = text(meta.state).toUpperCase();
  const containers = asRecord(root.containers);
  const cna = asRecord(containers?.cna) ?? {};
  const descriptions = Array.isArray(cna.descriptions) ? cna.descriptions : [];
  const english = descriptions.find((item) => text(asRecord(item)?.lang).toLowerCase() === "en");
  const description = stripInstructions(text(asRecord(english ?? descriptions[0])?.value));
  const facts = emptyFacts();
  facts.stateHint = state === "REJECTED" ? "rejected" : state === "RESERVED" ? "reserved" : "published";
  facts.title = text(cna.title) || undefined;
  facts.description = description || undefined;
  facts.published = text(meta.datePublished) || undefined;
  facts.modified = text(meta.dateUpdated) || undefined;
  const affected = Array.isArray(cna.affected) ? cna.affected : [];
  for (const item of affected) {
    const row = asRecord(item);
    if (!row) continue;
    const vendor = text(row.vendor);
    const product = text(row.product) || text(row.packageName);
    if (product) facts.products.push(vendor ? `${vendor} ${product}` : product);
    if (!facts.ecosystem && text(row.collectionURL).includes("pypi")) facts.ecosystem = "pypi";
    const versions = Array.isArray(row.versions) ? row.versions : [];
    for (const version of versions) {
      const entry = asRecord(version);
      if (!entry) continue;
      const lessThan = text(entry.lessThan);
      const status = text(entry.status);
      if (lessThan && status === "affected" && !facts.fixed) facts.fixed = lessThan;
      if (text(entry.version) && lessThan) facts.affected = `${text(entry.version)} < ${lessThan}`;
    }
  }
  facts.cwes = cweList([cna.problemTypes]);
  const metrics = Array.isArray(cna.metrics) ? cna.metrics : [];
  for (const metric of metrics) {
    const row = asRecord(metric);
    const cvss = asRecord(row?.cvssV3_1) ?? asRecord(row?.cvssV3_0) ?? asRecord(row?.cvssV4_0);
    if (!cvss) continue;
    if (cvss.baseScore != null) facts.cvss = String(cvss.baseScore);
    facts.severity = text(cvss.baseSeverity) || facts.severity;
    facts.vector = text(cvss.vectorString) || facts.vector;
  }
  const references = Array.isArray(cna.references) ? cna.references : [];
  for (const ref of references) pushRef(facts.references, asRecord(ref)?.url, "CVE.org");
  facts.remediation = description ? extractRemediation(description) : undefined;
  if (state === "REJECTED") {
    const reasons = Array.isArray(cna.rejectedReasons) ? cna.rejectedReasons : [];
    const reason = reasons.map((item) => text(asRecord(item)?.value)).find(Boolean);
    if (reason) facts.description = stripInstructions(reason);
  }
  return facts;
}

export function factsFromNvd(body: unknown): PartialFacts | null {
  const root = asRecord(body);
  const vulns = Array.isArray(root?.vulnerabilities) ? root.vulnerabilities : [];
  const cve = asRecord(asRecord(vulns[0])?.cve);
  if (!cve || !text(cve.id)) {
    if (root && root.totalResults === 0) return null;
    return null;
  }
  const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : [];
  const english = descriptions.find((item) => text(asRecord(item)?.lang) === "en");
  const description = stripInstructions(text(asRecord(english ?? descriptions[0])?.value));
  const facts = emptyFacts();
  const status = text(cve.vulnStatus);
  facts.nvdStatus = status || undefined;
  if (/reject/i.test(status)) facts.stateHint = "rejected";
  else if (/reserved/i.test(status)) facts.stateHint = "reserved";
  else facts.stateHint = "published";
  facts.description = description || undefined;
  facts.published = text(cve.published) || undefined;
  facts.modified = text(cve.lastModified) || undefined;
  facts.title = description ? excerpt(description, 90) : undefined;
  const weaknesses = Array.isArray(cve.weaknesses) ? cve.weaknesses : [];
  facts.cwes = cweList(weaknesses).filter((item) => item !== "NVD-CWE-NOINFO" && item !== "NVD-CWE-OTHER");
  const metrics = asRecord(cve.metrics);
  const v31 = Array.isArray(metrics?.cvssMetricV31) ? metrics.cvssMetricV31 : [];
  const v30 = Array.isArray(metrics?.cvssMetricV30) ? metrics.cvssMetricV30 : [];
  const cvss = asRecord(asRecord(v31[0] ?? v30[0])?.cvssData);
  if (cvss?.baseScore != null) facts.cvss = String(cvss.baseScore);
  facts.severity = text(cvss?.baseSeverity) || undefined;
  facts.vector = text(cvss?.vectorString) || undefined;
  const configs = Array.isArray(cve.configurations) ? cve.configurations : [];
  for (const config of configs) {
    const nodes = Array.isArray(asRecord(config)?.nodes) ? (asRecord(config)?.nodes as unknown[]) : [];
    for (const node of nodes) {
      const matches = Array.isArray(asRecord(node)?.cpeMatch) ? (asRecord(node)?.cpeMatch as unknown[]) : [];
      for (const match of matches) {
        const criteria = text(asRecord(match)?.criteria);
        const parts = criteria.split(":");
        const vendor = parts[3];
        const product = parts[4];
        if (vendor && product && vendor !== "*" && product !== "*") {
          facts.products.push(`${vendor} ${product}`.replace(/_/g, " "));
        }
      }
    }
  }
  const references = Array.isArray(cve.references) ? cve.references : [];
  for (const ref of references) pushRef(facts.references, asRecord(ref)?.url, text(asRecord(ref)?.source) || "NVD");
  if (text(cve.cisaExploitAdd)) facts.kev = true;
  facts.remediation = description ? extractRemediation(description) : undefined;
  return facts;
}

export function factsFromRedHat(body: unknown): PartialFacts | null {
  const row = asRecord(body);
  if (!row || !text(row.name).startsWith("CVE-")) return null;
  const facts = emptyFacts();
  facts.stateHint = "published";
  const details = Array.isArray(row.details) ? row.details.map((item) => (typeof item === "string" ? item : text(asRecord(item)?.detail))).join(" ") : text(row.details);
  facts.description = stripInstructions(details || text(row.statement)) || undefined;
  facts.severity = text(row.threat_severity) || undefined;
  facts.cwes = cweList([row.cwe]);
  const cvss3 = asRecord(row.cvss3);
  if (cvss3?.cvss3_base_score != null) facts.cvss = String(cvss3.cvss3_base_score);
  facts.vector = text(cvss3?.cvss3_scoring_vector) || undefined;
  const packages = Array.isArray(row.package_state) ? row.package_state : [];
  for (const item of packages) {
    const name = text(asRecord(item)?.package_name) || text(asRecord(item)?.product_name);
    if (name) facts.products.push(name);
    if (/fixed|not affected/i.test(text(asRecord(item)?.fix_state)) && !facts.fixed) facts.fixed = text(asRecord(item)?.fix_state);
  }
  facts.remediation = facts.description ? extractRemediation(facts.description) : undefined;
  pushRef(facts.references, `https://access.redhat.com/security/cve/${text(row.name)}`, "Red Hat");
  return facts.description || facts.products.length ? facts : null;
}

export function factsFromUbuntu(body: unknown): PartialFacts | null {
  const row = asRecord(body);
  if (!row || !text(row.id).startsWith("CVE-")) return null;
  const facts = emptyFacts();
  facts.stateHint = "published";
  facts.description = stripInstructions(text(row.ubuntu_description) || text(row.description)) || undefined;
  facts.severity = text(row.priority) || undefined;
  const notes = Array.isArray(row.notes) ? row.notes : [];
  const noteText = notes.map((item) => text(asRecord(item)?.note)).join(" ");
  facts.remediation = extractRemediation(`${facts.description ?? ""} ${noteText}`) ;
  const patches = asRecord(row.patches);
  if (patches) {
    for (const [name, value] of Object.entries(patches)) {
      facts.products.push(name);
      const releases = Array.isArray(value) ? value : [];
      for (const release of releases) {
        const status = text(asRecord(release)?.status);
        const version = text(asRecord(release)?.version) || text(asRecord(release)?.pocket);
        if (/released|fixed/i.test(status) && version && !facts.fixed) facts.fixed = version;
      }
    }
  }
  const references = Array.isArray(row.references) ? row.references : [];
  for (const ref of references) pushRef(facts.references, ref, "Ubuntu");
  pushRef(facts.references, `https://ubuntu.com/security/${text(row.id)}`, "Ubuntu");
  return facts;
}

export function factsFromGhsa(body: unknown): PartialFacts | null {
  const list = Array.isArray(body) ? body : [];
  const row = asRecord(list[0]);
  if (!row || !text(row.ghsa_id)) return null;
  const facts = emptyFacts();
  facts.stateHint = "published";
  facts.title = text(row.summary) || undefined;
  facts.description = stripInstructions(text(row.description) || text(row.summary)) || undefined;
  facts.published = text(row.published_at) || undefined;
  facts.modified = text(row.updated_at) || undefined;
  facts.severity = text(row.severity)?.toUpperCase() || undefined;
  const cvss = asRecord(row.cvss);
  if (cvss?.score != null) facts.cvss = String(cvss.score);
  facts.vector = text(cvss?.vector_string) || undefined;
  facts.cwes = cweList([row.cwes]);
  const vulns = Array.isArray(row.vulnerabilities) ? row.vulnerabilities : [];
  for (const item of vulns) {
    const pkg = asRecord(asRecord(item)?.package);
    const name = text(pkg?.name);
    if (name) facts.products.push(name);
    const ecosystem = text(pkg?.ecosystem).toLowerCase();
    if (ecosystem) facts.ecosystem = ecosystem;
    const patched = text(asRecord(asRecord(item)?.first_patched_version)?.identifier);
    if (patched && !facts.fixed) facts.fixed = patched;
    const range = text(asRecord(item)?.vulnerable_version_range);
    if (range && !facts.affected) facts.affected = range;
  }
  facts.remediation = facts.fixed ? `Upgrade to ${facts.products[0] ?? "the package"} ${facts.fixed} or later` : facts.description ? extractRemediation(facts.description) : undefined;
  pushRef(facts.references, row.html_url, "GHSA");
  return facts;
}

export function factsFromMsrc(body: unknown): PartialFacts | null {
  const row = asRecord(body);
  const list = Array.isArray(row?.value) ? row.value : [];
  const item = asRecord(list[0]);
  if (!item || !text(item.cveNumber || item.cveId)) return null;
  const facts = emptyFacts();
  facts.stateHint = "published";
  facts.title = text(item.cveTitle) || text(item.title) || undefined;
  facts.description = stripInstructions(text(item.description) || text(item.cveTitle) || text(item.unformattedDescription)) || undefined;
  facts.published = text(item.releaseDate) || undefined;
  if (item.cvssScore != null) facts.cvss = String(item.cvssScore);
  facts.vector = text(item.cvssVectorString) || text(item.vectorString) || undefined;
  const product = text(item.product) || text(item.articleTitle);
  if (product) facts.products.push(product);
  pushRef(facts.references, item.cveUrl || item.url, "MSRC");
  return facts.description || facts.title ? facts : null;
}

export function factsFromCisco(body: unknown): PartialFacts | null {
  const list = Array.isArray(body) ? body : Array.isArray(asRecord(body)?.publications) ? (asRecord(body)?.publications as unknown[]) : [];
  const row = asRecord(list[0]);
  if (!row) return null;
  const facts = emptyFacts();
  facts.stateHint = "published";
  facts.title = text(row.title) || text(row.identifier) || undefined;
  facts.description = stripInstructions(text(row.summary) || text(row.description) || text(row.title)) || undefined;
  facts.severity = text(row.severity) || undefined;
  if (row.cvssBaseScore != null) facts.cvss = String(row.cvssBaseScore);
  facts.cwes = cweList([row.cwe]);
  facts.published = text(row.firstPublished) || undefined;
  if (facts.title) facts.products.push(facts.title);
  pushRef(facts.references, row.url || row.publicationUrl, "Cisco");
  facts.remediation = facts.description ? extractRemediation(facts.description) : undefined;
  return facts.description ? facts : null;
}

const PARSERS: Record<SourceId, (body: unknown) => PartialFacts | null> = {
  nvd: factsFromNvd,
  cveawg: factsFromCveRecord,
  cvelist: factsFromCveRecord,
  redhat: factsFromRedHat,
  ubuntu: factsFromUbuntu,
  ghsa: factsFromGhsa,
  msrc: factsFromMsrc,
  cisco: factsFromCisco,
};

export function hitFromBody(id: SourceId, status: number, body: unknown): SourceHit {
  if (status === 404) return { id, status: "not-found", http: status };
  if (status === 403 || status === 429) return { id, status: "unavailable", http: status, reason: "rate-limit" };
  if (status < 200 || status >= 300) return { id, status: "unavailable", http: status, reason: `http-${status}` };
  if (id === "ghsa" && Array.isArray(body) && body.length === 0) return { id, status: "not-found", http: status };
  if (id === "cisco" && Array.isArray(body) && body.length === 0) return { id, status: "not-found", http: status };
  if (id === "msrc" && Array.isArray(asRecord(body)?.value) && (asRecord(body)?.value as unknown[]).length === 0) {
    return { id, status: "not-found", http: status };
  }
  if (id === "nvd") {
    const total = asRecord(body)?.totalResults;
    const vulns = asRecord(body)?.vulnerabilities;
    if (total === 0 || (Array.isArray(vulns) && vulns.length === 0)) return { id, status: "not-found", http: status };
  }
  const facts = PARSERS[id](body);
  if (!facts) return { id, status: "unavailable", http: status, reason: "unrecognized-response" };
  return { id, status: "ok", http: status, facts };
}

function sameProduct(a: string, b: string): boolean {
  const norm = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const left = norm(a);
  const right = norm(b);
  return left === right || left.endsWith(` ${right}`) || right.endsWith(` ${left}`);
}

function unionProducts(groups: string[][]): { products: string[]; conflict: boolean } {
  const products: string[] = [];
  for (const group of groups) {
    for (const name of group) {
      const clean = name.replace(/\s+/g, " ").trim();
      if (!clean) continue;
      const existing = products.find((item) => sameProduct(item, clean));
      if (!existing) products.push(clean);
      else if (clean.length > existing.length) products[products.indexOf(existing)] = clean;
    }
  }
  const conflict = products.length > 1 && !products.every((item) => sameProduct(item, products[0]!));
  return { products: products.slice(0, 6), conflict };
}

function mergeFacts(hits: SourceHit[]): { facts: PartialFacts[]; notes: string[] } {
  const facts = hits.filter((hit) => hit.status === "ok" && hit.facts).map((hit) => hit.facts!);
  const notes: string[] = [];
  const scores = facts.flatMap((item) => (item.cvss ? [`${item.cvss}`] : []));
  if (new Set(scores).size > 1) notes.push(`CVSS differs between sources (${scores.join(", ")}). The lesson does not average them.`);
  return { facts, notes };
}

function firstText(facts: PartialFacts[], pick: (item: PartialFacts) => string | undefined): string {
  for (const item of facts) {
    const value = pick(item);
    if (value) return value;
  }
  return "";
}

export function selectComponents(textBlob: string, products: string[], ecosystem?: string): ComponentId[] {
  const text = textBlob;
  const selected = new Set<ComponentId>();
  const add = (id: ComponentId) => selected.add(id);
  if (/reverse proxy|api gateway|ingress controller|\bingress\b|load balancer/i.test(text)) add("reverse-proxy");
  if (/\bfirewall\b/i.test(text)) add("firewall");
  if (/\bdns resolver\b|\bnameserver\b|\bdns server\b/i.test(text)) add("dns");
  if (/\bdatabase\b|\bmysql\b|\bpostgresql\b|\bsql server\b/i.test(text)) add("database");
  if (/\bcontainer\b|\bdocker\b|\bkubernetes\b/i.test(text)) add("container");
  if (/\bkernel\b|\bdevice driver\b|\boperating system boundary\b/i.test(text)) add("os-boundary");
  if (/buffer overflow|out-of-bounds|use-after-free|\bheap-based\b|\bstack-based\b/i.test(text)) {
    add("memory");
    add("process");
  }
  if (/hard-coded credential|default credential|\bauthentication\b|\bpassword\b/i.test(text)) add("session");
  if (/authorization bypass|improper authorization|privilege escalation/i.test(text)) add("authz");
  if (/path traversal|directory traversal/i.test(text)) add("filesystem");
  if (/interpretation conflict|route matcher|request path|input validation|\bsanitiz/i.test(text)) add("validation");
  if (/\blibraries?\b|\bdependenc(?:y|ies)\b|\bpackages?\b|\bframeworks?\b/i.test(text)) add("dependency");
  if (/\bframeworks?\b|\bweb applications?\b|\bapplication servers?\b|web management interface/i.test(text)) add("app-server");
  if (/\bidentity provider\b|\bactive directory\b/i.test(text)) add("identity");
  if (/\bcloud service\b|\biam role\b/i.test(text)) add("cloud");
  if (/\baudit log\b|\bsecurity monitoring\b/i.test(text)) add("monitoring");
  if (/\brouter\b/i.test(text) && !/request path|route matcher|router accepted/i.test(text)) add("router");
  if (/pypi|npm|maven|nuget|crates|rubygems|packagist/i.test(ecosystem ?? "")) add("dependency");
  if (selected.has("reverse-proxy") && (selected.has("app-server") || selected.has("dependency") || selected.has("validation"))) {
    add("trust-boundary");
  }
  if (selected.size === 0 && products.length === 1) add("app-server");
  return ORDER.filter((id) => selected.has(id)).slice(0, 6);
}

function decideState(idHits: SourceHit[], merged: PartialFacts[], description: string, products: string[], cwes: string[], cvss: string, remediation: string): IntelState {
  const ok = idHits.some((hit) => hit.status === "ok");
  const unavailable = idHits.some((hit) => hit.status === "unavailable");
  const missing = idHits.some((hit) => hit.status === "not-found");
  if (!ok) {
    if (missing && !unavailable) return "not-found";
    return "source-unavailable";
  }
  if (merged.some((item) => item.stateHint === "rejected")) return "rejected";
  const reserved = merged.some((item) => item.stateHint === "reserved");
  if (reserved && !description) return "reserved";
  if (!description) return "awaiting-enrichment";
  const nvdStatus = merged.map((item) => item.nvdStatus ?? "").join(" ");
  const waiting = /deferred|awaiting analysis|received|undergoing analysis/i.test(nvdStatus);
  if (waiting && cwes.length === 0 && !cvss) return "awaiting-enrichment";
  if (description && products.length > 0 && cwes.length > 0 && cvss && remediation) return "published-reviewed";
  return "published-partial";
}

function decideConfidence(state: IntelState, components: ComponentId[]): Confidence {
  if (state === "not-found" || state === "rejected" || state === "reserved" || state === "source-unavailable" || state === "awaiting-enrichment") {
    return "insufficient";
  }
  if (components.length >= 2) return "generated";
  if (components.length === 1) return "generated";
  return "insufficient";
}

export function stateLabel(state: IntelState, es: boolean): string {
  const labels: Record<IntelState, [string, string]> = {
    "published-reviewed": ["Facts complete", "Datos suficientes"],
    "published-partial": ["Partial information", "Información parcial"],
    "awaiting-enrichment": ["Awaiting enrichment", "Pendiente de clasificación"],
    reserved: ["Reserved", "Reservado"],
    rejected: ["Rejected", "Rechazado"],
    "not-found": ["Not found", "No encontrado"],
    "source-unavailable": ["Source unavailable", "Fuente no disponible"],
  };
  return es ? labels[state][1] : labels[state][0];
}

function deviceLabel(id: ComponentId, product?: string): string {
  switch (id) {
    case "reverse-proxy":
      return "Reverse proxy";
    case "validation":
      return "Route check";
    case "dependency":
      return product || "Dependency";
    case "app-server":
      return product && id === "app-server" && !product.includes(" ") ? product : "Application";
    case "trust-boundary":
      return "Trust boundary";
    case "memory":
      return "Memory";
    case "process":
      return "Process";
    case "os-boundary":
      return "OS boundary";
    case "session":
      return "Credentials";
    case "authz":
      return "Authorization";
    case "firewall":
      return "Firewall";
    case "router":
      return "Router";
    case "database":
      return "Database";
    case "container":
      return "Container";
    case "filesystem":
      return "Filesystem";
    case "monitoring":
      return "Monitoring";
    case "identity":
      return "Identity";
    case "cloud":
      return "Cloud";
    case "dns":
      return "DNS";
    default:
      return id;
  }
}

function place(components: ComponentId[], product?: string): Device[] {
  const count = components.length;
  return components.map((id, index) => ({
    id,
    label: deviceLabel(id, id === "dependency" || components.length === 1 ? product : undefined),
    kind: KIND[id],
    ip: id === "dependency" && product ? "named package" : "advisory",
    x: count === 1 ? 50 : Math.round(12 + index * (76 / (count - 1))),
    y: index % 2 === 0 ? 38 : 66,
  }));
}

function linksFor(devices: Device[]): [string, string][] {
  const links: [string, string][] = [];
  for (let index = 1; index < devices.length; index += 1) {
    links.push([devices[index - 1]!.id, devices[index]!.id]);
  }
  return links;
}

function beat(
  stage: string,
  title: string,
  titleEs: string,
  body: string,
  bodyEs: string,
  beginner: string,
  beginnerEs: string,
  advanced: string,
  advancedEs: string,
  extra?: { focus?: string; diagram?: Diagram },
): Omit<Beat, "t"> {
  return { stage, title, titleEs, body, bodyEs, beginner, beginnerEs, advanced, advancedEs, ...extra };
}

function composeScenario(evidence: Evidence): Scenario {
  const animated = buildAnimatedScenario(evidence);
  if (animated) return animated;
  const product = evidence.products[0];
  const devices = evidence.components.length ? place(evidence.components, product) : [{ id: "record", label: "Advisory", kind: "server" as const, ip: evidence.id, x: 50, y: 46 }];
  const diagram: Diagram | undefined = evidence.components.includes("validation")
    ? {
        kind: "compare",
        title: "Path check versus dispatch",
        titleEs: "Comprobación frente a despacho",
        note: "Conceptual. The advisory describes a path-interpretation conflict. No request is drawn.",
        noteEs: "Conceptual. El aviso describe un conflicto de interpretación de ruta. No se dibuja ninguna petición.",
        cells: [
          { label: "Checked path", state: "ok" },
          { label: "Dispatched path", state: "bad" },
        ],
      }
    : evidence.components.includes("memory")
      ? {
          kind: "memory",
          title: "Memory boundary",
          titleEs: "Límite de memoria",
          note: "Conceptual class picture. No overflow bytes are drawn.",
          noteEs: "Imagen de clase conceptual. No se dibujan bytes de desbordamiento.",
          cells: [
            { label: "Expected region", state: "ok" },
            { label: "Adjacent region", state: "bad" },
          ],
        }
      : undefined;
  const drafts: Omit<Beat, "t">[] = [];
  const status = stateLabel(evidence.state, false);
  const statusEs = stateLabel(evidence.state, true);
  drafts.push(
    beat(
      "Status",
      status,
      statusEs,
      `${evidence.id} is ${status.toLowerCase()}. ${evidence.notes[0] ?? "Only retrieved public fields are used."}`,
      `${evidence.id}: ${statusEs}. ${evidence.notes[0] ?? "Solo se usan los campos públicos recuperados."} El texto del aviso puede seguir en inglés.`,
      `Main idea: ${evidence.id} is shown only from public records. This is not an attack walkthrough.`,
      `Idea principal: ${evidence.id} se muestra solo con registros públicos. No es un recorrido de ataque.`,
      `Sources: ${evidence.sources.map((item) => `${item.id} ${item.status}`).join(", ") || "none"}. Confidence stays separate from this status. ${evidence.notes.join(" ")}`,
      `Fuentes: ${evidence.sources.map((item) => `${item.id} ${item.status}`).join(", ") || "ninguna"}. La confianza es distinta de este estado. ${evidence.notes.join(" ")}`,
      { focus: devices[0]?.id },
    ),
  );
  if (evidence.description && !["reserved", "rejected", "not-found", "source-unavailable"].includes(evidence.state)) {
    const quoted = excerpt(evidence.description, 500);
    drafts.push(
      beat(
        "Published",
        "What was published",
        "Lo publicado",
        `Published text: ${quoted}`,
        `Texto publicado (inglés): ${quoted}`,
        "Main idea: read the published description before trusting a picture. The picture is a model.",
        "Idea principal: lee la descripción publicada antes de fiarte de un dibujo. El dibujo es un modelo.",
        `Published text, not a reconstruction: ${quoted} Affected: ${evidence.affected ?? "not listed"}. Fixed boundary: ${evidence.fixed ?? "not listed"}.`,
        `Texto publicado, no una reconstrucción: ${quoted} Afectadas: ${evidence.affected ?? "no listadas"}. Límite corregido: ${evidence.fixed ?? "no listado"}.`,
        { focus: devices[0]?.id },
      ),
    );
  }
  if (devices.length > 1) {
    drafts.push(
      beat(
        "Architecture",
        "Where the named parts sit",
        "Dónde están las partes citadas",
        `The picture places only parts named by the advisory: ${devices.map((device) => device.label).join(", ")}. Lines are relationships, not captured traffic.`,
        `El dibujo coloca solo partes nombradas por el aviso: ${devices.map((device) => device.label).join(", ")}. Las líneas son relaciones, no tráfico capturado.`,
        "Main idea: boxes appear only when the advisory names that kind of part.",
        "Idea principal: una caja aparece solo si el aviso nombra ese tipo de parte.",
        `Component ids: ${evidence.components.join(", ")}. No packet was added to fill the timeline.`,
        `Identificadores: ${evidence.components.join(", ")}. No se añadió ningún paquete para rellenar la línea de tiempo.`,
        { focus: devices[1]?.id },
      ),
    );
  }
  if (evidence.cwes.length || diagram) {
    drafts.push(
      beat(
        "Weakness",
        "Documented weakness",
        "Debilidad documentada",
        evidence.cwes.length
          ? `Cited classification: ${evidence.cwes.join(", ")}. This beat does not demonstrate the weakness.`
          : "A weakness class was not cited. The diagram is only the contrast named by the advisory.",
        evidence.cwes.length
          ? `Clasificación citada: ${evidence.cwes.join(", ")}. Este paso no demuestra la debilidad.`
          : "No se citó una clase de debilidad. El diagrama es solo el contraste que nombra el aviso.",
        "Main idea: the label is the published weakness class, not a procedure.",
        "Idea principal: la etiqueta es la clase publicada, no un procedimiento.",
        `CWE URLs are citations only. ${evidence.cwes.map((item) => `https://cwe.mitre.org/data/definitions/${item.replace(/\D/g, "")}.html`).join(" ")}`,
        `Las URL de CWE son citas. ${evidence.cwes.map((item) => `https://cwe.mitre.org/data/definitions/${item.replace(/\D/g, "")}.html`).join(" ")}`,
        { focus: devices.find((device) => device.id === "validation" || device.id === "memory")?.id ?? devices[0]?.id, diagram },
      ),
    );
  }
  if (evidence.impacts.length) {
    const named = evidence.impacts.join(", ");
    drafts.push(
      beat(
        "Impact",
        "Published impact rating",
        "Impacto publicado",
        `The published CVSS vector marks ${named}. Availability is omitted when the vector says None. This is a score, not an incident narrative.`,
        `El vector CVSS publicado marca ${named}. La disponibilidad se omite cuando el vector dice None. Es una puntuación, no un relato de incidente.`,
        "Main idea: impact text comes from the score’s C, I, and A letters.",
        "Idea principal: el impacto sale de las letras C, I y A de la puntuación.",
        `Vector ${evidence.vector ?? "not published"}. Score ${evidence.cvss ?? "n/a"} ${evidence.severity ?? ""}.`.trim(),
        `Vector ${evidence.vector ?? "no publicado"}. Puntuación ${evidence.cvss ?? "n/d"} ${evidence.severity ?? ""}.`.trim(),
      ),
    );
  }
  if (evidence.remediation || evidence.fixed) {
    drafts.push(
      beat(
        "Remediation",
        "Published fix",
        "Corrección publicada",
        evidence.remediation ?? `Versions below ${evidence.fixed} are listed as affected.`,
        evidence.remediation
          ? `Corrección publicada (inglés): ${evidence.remediation}`
          : `Las versiones anteriores a ${evidence.fixed} figuran como afectadas.`,
        "Main idea: apply the vendor’s published fix. This page does not ship a patch.",
        "Idea principal: aplica la corrección publicada por el fabricante. Esta página no trae un parche.",
        `Fixed boundary from the record: ${evidence.fixed ?? "see the remediation sentence"}. No exploit string is included.`,
        `Límite corregido del registro: ${evidence.fixed ?? "mira la frase de corrección"}. No se incluye ninguna cadena de explotación.`,
        { focus: devices[devices.length - 1]?.id },
      ),
    );
  }
  if (drafts.length === 1 && evidence.state === "source-unavailable") {
    drafts.push(
      beat(
        "Limit",
        "Not the same as missing",
        "No es lo mismo que ausente",
        "A source failed or was rate-limited. That is not evidence that the CVE does not exist. Retry later. Library lessons still work offline.",
        "Una fuente falló o limitó las peticiones. Eso no demuestra que el CVE no exista. Reintenta más tarde. Las lecciones locales siguen sin red.",
        "Main idea: a failed request stays a failed request.",
        "Idea principal: una petición fallida sigue siendo una petición fallida.",
        `Reasons: ${evidence.sources.map((item) => `${item.id}:${item.reason ?? item.status}`).join(", ")}.`,
        `Motivos: ${evidence.sources.map((item) => `${item.id}:${item.reason ?? item.status}`).join(", ")}.`,
      ),
    );
  }
  const beats: Beat[] = drafts.map((item, index) => ({ ...item, t: index * 7 }));
  const cweRefs = evidence.cwes.slice(0, 3).map((item) => ({
    label: item,
    href: `https://cwe.mitre.org/data/definitions/${item.replace(/\D/g, "")}.html`,
  }));
  return {
    id: `intel-${evidence.id}`,
    title: `${evidence.id} — ${evidence.title || status}`,
    titleEs: `${evidence.id} — ${evidence.title || statusEs}`,
    summary: evidence.description ? excerpt(evidence.description, 280) : status,
    summaryEs: evidence.description ? `Texto publicado (inglés): ${excerpt(evidence.description, 240)}` : statusEs,
    confidence: evidence.confidence,
    citations: [
      { label: `NVD — ${evidence.id}`, href: `https://nvd.nist.gov/vuln/detail/${evidence.id}` },
      { label: `CVE.org — ${evidence.id}`, href: `https://www.cve.org/CVERecord?id=${evidence.id}` },
      ...cweRefs,
      ...evidence.references.slice(0, 4).map((ref) => ({ label: ref.source, href: ref.url })),
    ],
    duration: Math.max(8, (beats.at(-1)?.t ?? 0) + 8),
    devices,
    links: devices.length > 1 ? linksFor(devices) : [],
    beats,
    packets: [],
    animationMode: "information",
    visuals: [],
    limits: "Source-supported educational picture. No packets were drawn. This is not a verified reconstruction.",
    limitsEs: "Imagen educativa basada en fuentes. No se dibujaron paquetes. No es una reconstrucción verificada.",
  };
}

export function lessonFromSources(
  cveId: string,
  hits: SourceHit[],
  checkedAt = new Date().toISOString(),
  options?: { kev?: boolean | "unknown" },
): IntelLesson {
  const id = cveId.toUpperCase();
  const { facts, notes } = mergeFacts(hits);
  const { products, conflict } = unionProducts(facts.map((item) => item.products));
  if (conflict) notes.push(`Sources name more than one product: ${products.join("; ")}. No third product was invented.`);
  const description = stripInstructions(firstText(facts, (item) => item.description));
  const cwes = [...new Set(facts.flatMap((item) => item.cwes))].filter((item) => !/NOINFO|OTHER/i.test(item));
  const cvss = firstText(facts, (item) => item.cvss);
  const vector = firstText(facts, (item) => item.vector);
  const remediation = firstText(facts, (item) => item.remediation) || (firstText(facts, (item) => item.fixed) ? `Upgrade to ${firstText(facts, (item) => item.fixed)} or later` : "");
  const fixed = firstText(facts, (item) => item.fixed);
  const state = CVE_RE.test(id) ? decideState(hits, facts, description, products, cwes, cvss, remediation) : "not-found";
  const ecosystem = facts.find((item) => item.ecosystem)?.ecosystem;
  const blob = `${facts.map((item) => item.title ?? "").join(" ")} ${description} ${products.join(" ")} ${cwes.join(" ")}`;
  const components = ["rejected", "reserved", "not-found", "source-unavailable", "awaiting-enrichment"].includes(state)
    ? []
    : selectComponents(blob, products, ecosystem);
  const kevHit = facts.find((item) => item.kev === true);
  if (options?.kev === true) notes.push("Present in the supplied CISA KEV set.");
  else if (options?.kev === false) notes.push("Not in the supplied CISA KEV set.");
  else if (!kevHit) notes.push("KEV catalog was not checked. Unknown is not the same as absent.");
  const evidence: Evidence = {
    id,
    state,
    title: firstText(facts, (item) => item.title) || (description ? excerpt(description, 80) : stateLabel(state, false)),
    description,
    published: firstText(facts, (item) => item.published) || undefined,
    modified: firstText(facts, (item) => item.modified) || undefined,
    products,
    affected: firstText(facts, (item) => item.affected) || undefined,
    fixed: fixed || undefined,
    cwes,
    cvss: cvss || undefined,
    severity: firstText(facts, (item) => item.severity) || undefined,
    vector: vector || undefined,
    impacts: impactsFromVector(vector || undefined),
    remediation: remediation || undefined,
    references: facts.flatMap((item) => item.references).filter((ref, index, list) => list.findIndex((item) => item.url === ref.url) === index).slice(0, 8),
    kev: options?.kev === true || options?.kev === false ? options.kev : kevHit ? true : "unknown",
    confidence: "insufficient",
    notes,
    sources: hits.map((hit) => ({ id: hit.id, status: hit.status, reason: hit.reason })),
    completeness: "empty",
    visualization: "information",
    patch: remediation || fixed ? "yes" : "unknown",
    components,
  };
  evidence.confidence = decideConfidence(state, components);
  evidence.visualization = components.length > 0 ? "architecture" : "information";
  evidence.completeness = state === "published-reviewed" ? "full" : state === "published-partial" ? "partial" : "empty";
  if (!description && state !== "not-found") {
    evidence.notes.push("No narrative was invented for the empty description.");
  }
  const scenario = composeScenario(evidence);
  evidence.visualization = scenario.animationMode === "information" ? "information" : "architecture";
  return { evidence, scenario, checkedAt, fingerprint: fingerprintEvidence(evidence), history: [] };
}

export function fingerprintEvidence(evidence: Evidence): string {
  return [
    evidence.id,
    evidence.state,
    evidence.description.slice(0, 400),
    evidence.products.join("|"),
    evidence.cwes.join("|"),
    evidence.cvss ?? "",
    evidence.fixed ?? "",
    evidence.remediation ?? "",
    evidence.vector ?? "",
    evidence.components.join("|"),
  ].join("§");
}

export function evidenceToCveRecord(evidence: Evidence) {
  return {
    id: evidence.id,
    description: evidence.description,
    cvss: evidence.cvss,
    severity: evidence.severity,
    cwes: evidence.cwes,
    kev: evidence.kev === true,
    kevChecked: evidence.kev !== "unknown",
    published: evidence.published,
    references: evidence.references,
    products: evidence.products,
  };
}
