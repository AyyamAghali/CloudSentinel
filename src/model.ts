import definitions from "./controls.json" with { type: "json" };
export const controls = definitions.map(
  ([id, service, severity, title, fix]) => ({
    id,
    service,
    severity,
    title,
    fix,
  }),
);
export type Control = (typeof controls)[number];
export const catalog = new Map(controls.map((c) => [c.id, c]));
export const services = [...new Set(controls.map((c) => c.service))];
export const severities = ["Critical", "High", "Medium"];
export type Row = {
  id: string;
  resource: string;
  status: "pass" | "fail";
  evidence: string;
};
export type Issue = { scope: string; resource: string; reason: string };
export type Report = {
  schema: "cloudsentinel/1";
  account: string;
  region: string;
  scannedAt: string;
  results: Row[];
  errors: Issue[];
};
export const key = (r: Report) => [r.account, r.region, r.scannedAt].join("/");
const rowKey = (r: Row) => JSON.stringify([r.id, r.resource]);
function field(s: unknown, limit = 1024): string {
  if (
    typeof s !== "string" ||
    !s.trim() ||
    s.length > limit ||
    /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(s)
  )
    throw Error("Invalid report field.");
  return s;
}
export function parseReport(input: unknown): Report {
  const bad = () => {
    throw Error("Choose a valid CloudSentinel v1 JSON report.");
  };
  const r = input as Report;
  if (
    !r ||
    r.schema !== "cloudsentinel/1" ||
    !/^\d{12}$/.test(field(r.account)) ||
    !/^[a-z]{2}(-[a-z]+){1,3}-\d{1,2}$/.test(field(r.region)) ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|\+00:00)$/.test(
      field(r.scannedAt),
    ) ||
    !Number.isFinite(Date.parse(r.scannedAt)) ||
    !Array.isArray(r.results) ||
    !Array.isArray(r.errors) ||
    r.results.length + r.errors.length > 50000 ||
    !(r.results.length + r.errors.length)
  )
    bad();
  const seen = new Set<string>();
  const results = r.results.map((row) => {
    if (
      !row ||
      !catalog.has(row.id) ||
      !["pass", "fail"].includes(row.status) ||
      seen.has(rowKey(row))
    )
      bad();
    seen.add(rowKey(row));
    return {
      id: row.id,
      status: row.status,
      resource: field(row.resource),
      evidence: field(row.evidence),
    };
  });
  const errors = r.errors.map((e) => ({
    scope: field(e.scope, 120),
    resource: field(e.resource),
    reason: field(e.reason, 160),
  }));
  return {
    schema: r.schema,
    account: r.account,
    region: r.region,
    scannedAt: r.scannedAt,
    results,
    errors,
  };
}
export function summary(r: Report) {
  const fails = r.results.filter((x) => x.status === "fail");
  const passed = r.results.length - fails.length;
  return {
    fails,
    passed,
    score:
      r.errors.length || !r.results.length
        ? null
        : Math.round((passed * 100) / r.results.length),
  };
}
export function changes(current: Report, previous: Report) {
  if (
    current.account !== previous.account ||
    current.region !== previous.region
  )
    throw Error("Account or region mismatch");
  const curr = new Map(current.results.map((r) => [rowKey(r), r.status]));
  const prev = new Map(previous.results.map((r) => [rowKey(r), r.status]));
  return {
    opened: summary(current).fails.filter(
      (r) => prev.get(rowKey(r)) !== "fail",
    ),
    fixed: summary(previous).fails.filter(
      (r) => curr.get(rowKey(r)) === "pass",
    ),
    absent: summary(previous).fails.filter((r) => !curr.has(rowKey(r))),
  };
}
export function csv(report: Report) {
  const escape = (v: string) =>
    '"' + (/^[\s]*[=+@-]/.test(v) ? "'" : "") + v.replaceAll('"', '""') + '"';
  const meta = [report.account, report.region, report.scannedAt];
  return [
    [
      "Account",
      "Region",
      "Time",
      "Control",
      "Service",
      "Severity",
      "Check",
      "Resource",
      "Status",
      "Evidence",
      "Remediation",
    ],
    ...report.results.map((row) => {
      const c = catalog.get(row.id)!;
      return [
        ...meta,
        c.id,
        c.service,
        c.severity,
        c.title,
        row.resource,
        row.status,
        row.evidence,
        c.fix,
      ];
    }),
    ...report.errors.map((e) => [
      ...meta,
      e.scope,
      "",
      "",
      "",
      e.resource,
      "unknown",
      e.reason,
      "Check collection permissions and rerun.",
    ]),
  ]
    .map((line) => line.map(escape).join(","))
    .join("\r\n");
}
