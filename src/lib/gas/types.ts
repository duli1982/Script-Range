export type Severity = "critical" | "high" | "medium" | "low";

export type SessionIdentity = {
  active: string;
  effective: string;
};

export type ExecuteAs = "USER_DEPLOYING" | "USER_ACCESSING";
export type WebAppAccess = "MYSELF" | "DOMAIN" | "ANYONE" | "ANYONE_ANONYMOUS";

export type Manifest = {
  timeZone: string;
  runtimeVersion: "V8";
  oauthScopes: string[];
  webapp?: {
    executeAs: ExecuteAs;
    access: WebAppAccess;
  };
};

export type Fixture = {
  spreadsheetId: string;
  sheets: Record<string, string[][]>;
  files: { id: string; name: string; content: string; sharing: string }[];
  folders: { id: string; name: string }[];
  properties: Record<string, string>;
  urls: Record<string, { status: number; body: string }>;
  allowHosts: string[];
  events: { title: string; start: string; end: string; description?: string }[];
  secrets: string[];
  sensitiveMarkers: string[];
};

export type FixturePatch = {
  sheets?: Record<string, string[][]>;
  properties?: Record<string, string>;
  urls?: Record<string, { status: number; body: string }>;
};

export type Expectation = {
  returns?: unknown;
  returnsIncludes?: string;
  errorIncludes?: string;
  emailCount?: number;
  emailTo?: string;
  fetchCount?: number;
  fetchUrlIncludes?: string;
  cell?: { sheet: string; row: number; col: number; equals: string };
  propertyIncludes?: { key: string; includes: string };
  eventCount?: number;
  eventTitleIncludes?: string;
  fileNamed?: string;
  shareCount?: number;
};

export type DetectorId =
  | "xss"
  | "ssrf"
  | "public-share"
  | "open-relay"
  | "data-leak"
  | "eval"
  | "unauth-mutation"
  | "secret-log"
  | "formula-injection"
  | "clickjacking"
  | "oauth-token-leak"
  | "trigger-install"
  | "mail-flood"
  | "open-redirect"
  | "exfil";

export type TestCase = {
  id: string;
  title: string;
  entry: string;
  args: unknown[];
  session?: SessionIdentity;
  fixturePatch?: FixturePatch;
  expect: Expectation;
};

export type AttackCase = {
  id: string;
  title: string;
  detail: string;
  entry: string;
  args: unknown[];
  session?: SessionIdentity;
  fixturePatch?: FixturePatch;
  detector: DetectorId;
  probe?: string;
};

export type ScriptFile = {
  path: string;
  kind: "script" | "html";
  source: string;
};

export type Project = {
  id: string;
  name: string;
  summary: string;
  source: string;
  files?: ScriptFile[];
  manifest: Manifest;
  fixture: Fixture;
  session: SessionIdentity;
  tests: TestCase[];
  attacks: AttackCase[];
};

export type TraceEvent = {
  service: string;
  method: string;
  args: string;
};

export type LogLine = {
  level: "log" | "warn" | "error";
  message: string;
};

export type Outcome = {
  ok: boolean;
  returned: unknown;
  error?: string;
  trace: TraceEvent[];
  logs: LogLine[];
  sheets: Record<string, string[][]>;
  properties: Record<string, string>;
  emails: { to: string; subject: string; body: string; htmlBody?: string }[];
  fetches: { url: string; method: string; body?: string }[];
  shares: { fileId: string; access: string; permission: string }[];
  events: { title: string; start: string; end: string; description?: string }[];
  files: { id: string; name: string; content: string; sharing: string }[];
  evalCalls: number;
  evalCodes: string[];
  mutated: boolean;
  /** Triggers the run installed (ScriptApp.newTrigger(...).create()). */
  triggers: { handler: string; type: string }[];
  /** Apps Script APIs the script called that the range does not mock yet. */
  unsupported: string[];
  /** Top-level script functions that ran at least once (coverage). */
  called: string[];
  /** Files moved to the trash. */
  trashed: string[];
};

export type Finding = {
  id: string;
  rule: string;
  severity: Severity;
  title: string;
  detail: string;
  fix: string;
  line?: number;
  source: "static" | "dynamic";
};

export type CaseResult = {
  id: string;
  kind: "test" | "attack";
  pass: boolean;
  detail: string;
  finding?: Finding;
  outcome: Outcome;
};
