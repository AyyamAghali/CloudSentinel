import { useState, useEffect } from "react";
import {
  LayoutDashboard,
  ShieldAlert,
  History,
  ListChecks,
  BookOpen,
  ArrowUpRight,
  ArrowRight,
  PanelLeft,
  ChevronRight,
  ChevronLeft,
  ChevronDown,
  LockKeyhole,
  Upload,
  ScanLine,
  HardDrive,
  Database,
  Users,
  Server,
  Cloud,
  FileClock,
  Search,
  Trash2,
  Download,
  Info,
  Menu,
  Monitor,
  Save,
  FileJson,
  FileSpreadsheet,
} from "lucide-react";
import {
  catalog,
  controls,
  services,
  severities,
  changes,
  summary,
  key,
  csv,
  type Report,
  type Row,
  type Control,
} from "./model";
import { Scan, Modal, repo } from "./Scan";
import { merge, load, persist } from "./storage";

const nav = [
  ["Overview", LayoutDashboard],
  ["Findings", ShieldAlert],
  ["Scan history", History],
  ["Controls", ListChecks],
] as const;
const serviceIcons = [Users, HardDrive, Server, Database, Cloud];
const serviceNames = [
  "Identity & Access Management",
  "Simple Storage Service",
  "Elastic Compute Cloud",
  "Relational Database Service",
  "CloudTrail",
];
function ServiceIcon({ service }: { service: string }) {
  const i = services.indexOf(service),
    Icon = serviceIcons[i];
  return (
    <span className={"svc s" + i}>
      <Icon />
    </span>
  );
}
const formatDate = (r: Report) =>
  new Date(r.scannedAt).toLocaleString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
function download(report: Report, format: "json" | "csv") {
  const blob = new Blob(
    [format === "json" ? JSON.stringify(report, null, 2) : csv(report)],
    { type: format === "json" ? "application/json" : "text/csv;charset=utf-8" },
  );
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download =
    "cloudsentinel-" +
    report.region +
    "-" +
    Date.parse(report.scannedAt) +
    "." +
    format;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const any = "All services";
function App() {
  const [page, setPage] = useState<string>("Overview"),
    [menu, setMenu] = useState(false),
    [small, setSmall] = useState(false);
  const [history, setHistory] = useState<Report[]>(load),
    [report, setReport] = useState<Report | undefined>(history[0]);
  const [modal, setModal] = useState(""),
    [message, setMessage] = useState(""),
    [detail, setDetail] = useState<{ c: Control; row?: Row }>(),
    [pending, setPending] = useState<Report>();
  const [query, setQuery] = useState(""),
    [filter, setFilter] = useState(any),
    [severity, setSeverity] = useState("All severities"),
    [status, setStatus] = useState("Failed"),
    [index, setIndex] = useState(0);
  const [expanded, setExpanded] = useState("");
  const stats = report ? summary(report) : undefined;
  const saved = report && history.some((r) => key(r) === key(report));
  const previous =
    report &&
    history.find(
      (r) =>
        r.account === report.account &&
        r.region === report.region &&
        Date.parse(r.scannedAt) < Date.parse(report.scannedAt),
    );
  const delta = previous && report ? changes(report, previous) : undefined;
  const go = (p: string, f = any) => {
    setPage(p);
    setFilter(f);
    setQuery("");
    setStatus("Failed");
    setSeverity("All severities");
    setIndex(0);
    setMenu(false);
    setExpanded("");
    window.scrollTo(0, 0);
  };
  function store(next: Report[]) {
    try {
      persist(next);
      setHistory(next);
      return true;
    } catch {
      setMessage(
        "Browser storage is unavailable or full. Download the report to keep a copy.",
      );
      return false;
    }
  }
  function open(r: Report, save = false) {
    setMessage("");
    setReport(r);
    setModal("");
    go("Overview");
    if (save) store(merge(history, r));
  }
  function inspect(c: Control, row?: Row) {
    setDetail({ c, row });
    setModal("detail");
  }
  function match(c: Control, row?: Row) {
    return (
      (filter === any || filter === c.service) &&
      (severity === "All severities" || severity === c.severity) &&
      [c.title, c.id, row?.resource, c.service, row?.evidence]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase().trim())
    );
  }
  useEffect(() => {
    document.title = page + " · CloudSentinel";
  }, [page]);
  const rows =
    page === "Findings" && report
      ? report.results
          .filter(
            (r) =>
              (status === "All results" ||
                (status === "Failed" ? "fail" : "pass") === r.status) &&
              match(catalog.get(r.id)!, r),
          )
          .sort(
            (a, b) =>
              severities.indexOf(catalog.get(a.id)!.severity) -
              severities.indexOf(catalog.get(b.id)!.severity),
          )
      : [];
  function historyList(list: Report[]) {
    return list.length ? (
      <div className="history">
        {list.map((r) => (
          <div className="hist" key={key(r)}>
            <button onClick={() => open(r)}>
              <FileClock />
              <span>
                <b>
                  {r.account} · {r.region}
                </b>
                <small>
                  {formatDate(r)} ·{" "}
                  {r.errors.length
                    ? "Partial scan"
                    : summary(r).fails.length + " failed"}
                </small>
              </span>
              <ChevronRight />
            </button>
            {page === "Scan history" && (
              <button
                className="icon"
                aria-label="Delete scan"
                onClick={() => {
                  setPending(r);
                  setModal("delete");
                }}
              >
                <Trash2 />
              </button>
            )}
          </div>
        ))}
      </div>
    ) : (
      <div className="empty">
        <div className="emptyIcon">
          <History />
        </div>
        <h3>No saved scans</h3>
        <p>
          Save a scan to track security
          <br />
          changes over time.
        </p>
      </div>
    );
  }
  function findings(list: Row[]) {
    return list.map((row) => {
      const c = catalog.get(row.id)!;
      return (
        <button
          key={JSON.stringify([row.id, row.resource])}
          className="line"
          onClick={() => inspect(c, row)}
        >
          <ServiceIcon service={c.service} />
          <span className="grow">
            <b>{c.title}</b>
            <small>
              {c.id} · {row.resource}
            </small>
          </span>
          <span
            className={
              "badge " + (row.status === "pass" ? "Passed" : c.severity)
            }
          >
            {row.status === "pass" ? "Passed" : c.severity}
          </span>
          <ChevronRight />
        </button>
      );
    });
  }
  const emptyScan = (
    <section className="hero">
      <div>
        <span className="eyebrow">
          <span className="aws">aws</span> Amazon Web Services
        </span>
        <h2>Run your first security scan</h2>
        <p>
          Check your AWS configuration for security risks and get clear steps to
          fix each finding.
        </p>
        <div className="actions">
          <button className="primary" onClick={() => setModal("CloudShell")}>
            <ScanLine />
            Start scan
          </button>
          <button className="secondary" onClick={() => setModal("Import JSON")}>
            <Upload />
            Import report
          </button>
        </div>
      </div>
      <img src="/posture.svg" alt="" />
    </section>
  );
  return (
    <>
      {menu && (
        <button
          className="overlay"
          aria-label="Close navigation"
          onClick={() => setMenu(false)}
        />
      )}
      <aside className={(menu ? "shown " : "") + (small ? "mini" : "")}>
        <button
          className="brand"
          aria-label="CloudSentinel overview"
          onClick={() => go("Overview")}
        >
          <img src="/mark.svg" alt="" />
          <span>CloudSentinel</span>
        </button>
        <nav>
          <label>Workspace</label>
          {nav.map(([p, Icon]) => (
            <button
              key={p}
              title={p}
              className={page === p ? "selected" : ""}
              aria-current={page === p ? "page" : undefined}
              onClick={() => go(p)}
            >
              <Icon />
              <span>{p}</span>
              {p === "Findings" && !!stats?.fails.length && (
                <em>{stats.fails.length}</em>
              )}
            </button>
          ))}
          <label>Resources</label>
          <button
            title="Scan guide"
            onClick={() => {
              setMenu(false);
              setModal("CloudShell");
            }}
          >
            <BookOpen />
            <span>Scan guide</span>
          </button>
          <a
            href={repo}
            title="GitHub repository"
            target="_blank"
            rel="noreferrer"
          >
            <svg viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 .7A11.6 11.6 0 0 0 8.33 23.3c.58.11.79-.25.79-.56v-2.2c-3.23.7-3.91-1.36-3.91-1.36-.53-1.34-1.29-1.69-1.29-1.69-1.05-.72.08-.7.08-.7 1.17.08 1.78 1.2 1.78 1.2 1.04 1.77 2.72 1.26 3.38.96.1-.75.4-1.26.74-1.55-2.58-.29-5.29-1.29-5.29-5.74 0-1.27.46-2.31 1.2-3.12-.12-.3-.52-1.48.12-3.07 0 0 .98-.31 3.2 1.19a11 11 0 0 1 5.84 0c2.22-1.5 3.2-1.19 3.2-1.19.64 1.59.24 2.77.12 3.07.75.81 1.2 1.85 1.2 3.12 0 4.46-2.72 5.45-5.31 5.74.42.36.79 1.07.79 2.17v3.17c0 .31.21.68.8.56A11.6 11.6 0 0 0 12 .7Z" />
            </svg>
            <span>GitHub</span>
            <ArrowUpRight />
          </a>
        </nav>
        <button
          className="privacy"
          title="Browser storage"
          onClick={() => {
            setMenu(false);
            setModal("privacy");
          }}
        >
          <Monitor />
          <span>
            <b>Local workspace</b>
            <small>Browser storage</small>
          </span>
          <Info />
        </button>
      </aside>
      <div className={"shell " + (small ? "collapsed" : "")}>
        <div className="top">
          <button
            className="icon desktop"
            aria-label="Toggle sidebar"
            onClick={() => setSmall(!small)}
          >
            <PanelLeft />
          </button>
          <button
            className="icon mobile"
            aria-label="Open navigation"
            onClick={() => setMenu(true)}
          >
            <Menu />
          </button>
          <i />
          <span>Workspace</span>
          <ChevronRight />
          <b>{page}</b>
          <button className="privacyLink" onClick={() => setModal("privacy")}>
            <LockKeyhole />
            Privacy & data
          </button>
        </div>
        <main>
          <header className="pageHead">
            <div>
              <h1>
                {page === "Overview"
                  ? "Security overview"
                  : page === "Controls"
                    ? "Security controls"
                    : page}
              </h1>
              <p>
                {page === "Overview"
                  ? report
                    ? report.account +
                      "  /  " +
                      report.region +
                      "  ·  " +
                      formatDate(report)
                    : "Monitor your AWS security posture and prioritize risks."
                  : page === "Controls"
                    ? "Explore all " +
                      controls.length +
                      " configuration checks across " +
                      services.length +
                      " AWS services."
                    : page === "Findings"
                      ? report
                        ? report.account +
                          " · " +
                          report.region +
                          " · " +
                          formatDate(report)
                        : "Review your results and remediation steps."
                      : "Reports saved on this device. Open a scan to review its results."}
              </p>
            </div>
            {report && page === "Overview" ? (
              <div className="actions">
                <button
                  className="secondary"
                  onClick={() => setModal("export")}
                >
                  <Download />
                  Export
                </button>
                <button
                  className="primary"
                  onClick={() => setModal("CloudShell")}
                >
                  <ScanLine />
                  New scan
                </button>
              </div>
            ) : (
              page !== "Overview" && (
                <button
                  className="secondary"
                  onClick={() => setModal("Import JSON")}
                >
                  <Upload />
                  Import report
                </button>
              )
            )}
          </header>
          {message && <p role="alert">{message}</p>}
          {page === "Overview" && (
            <>
              {!report || !stats ? (
                emptyScan
              ) : (
                <>
                  <div className="metrics">
                    {[
                      [
                        "Pass rate",
                        stats.score === null ? "Partial" : stats.score + "%",
                      ],
                      ["Failed checks", stats.fails.length],
                      ["Passed checks", stats.passed],
                      ["Collection errors", report.errors.length],
                    ].map(([label, value]) => (
                      <div key={label}>
                        <span>{label}</span>
                        <strong>{value}</strong>
                      </div>
                    ))}
                  </div>
                  <div className="bar">
                    <span>
                      {saved
                        ? "Saved in this browser"
                        : "Unsaved · held in this tab"}
                    </span>
                    {!saved && (
                      <button
                        className="link"
                        onClick={() => store(merge(history, report))}
                      >
                        <Save />
                        Save scan
                      </button>
                    )}
                    <button
                      className="link"
                      onClick={() => {
                        setReport(undefined);
                        setMessage("");
                      }}
                    >
                      Close report
                    </button>
                  </div>
                  {report.errors.length > 0 && (
                    <details className="warn">
                      <summary>
                        Partial scan · Review {report.errors.length} collection
                        errors
                      </summary>
                      <p>
                        Score withheld. Check permissions and rerun. Unavailable
                        checks are never treated as passes.
                      </p>
                      {report.errors.slice(0, 100).map((e, i) => (
                        <p key={i}>
                          {e.scope} · {e.resource} · {e.reason}
                        </p>
                      ))}
                      {report.errors.length > 100 && (
                        <p>Export for the complete list.</p>
                      )}
                    </details>
                  )}
                  {delta && previous && (
                    <section className="card compare">
                      <h3>Since {formatDate(previous)}</h3>
                      <p>
                        {delta.opened.length} newly observed failures ·{" "}
                        {delta.fixed.length} verified fixes ·{" "}
                        {delta.absent.length} no longer evaluated
                      </p>
                      {[delta.opened, delta.fixed, delta.absent].map(
                        (list, i) =>
                          list.length ? (
                            <details key={i}>
                              <summary>
                                {
                                  [
                                    "Newly observed",
                                    "Now passing",
                                    "No longer evaluated",
                                  ][i]
                                }
                              </summary>
                              {list.slice(0, 100).map((x, k) => (
                                <p key={k}>
                                  {x.id} · {x.resource}
                                </p>
                              ))}
                            </details>
                          ) : null,
                      )}
                    </section>
                  )}
                  <section className="card">
                    <header>
                      <h2>Priority findings</h2>
                      <button className="link" onClick={() => go("Findings")}>
                        All results <ArrowRight />
                      </button>
                    </header>
                    {stats.fails.length ? (
                      findings(
                        [...stats.fails]
                          .sort(
                            (a, b) =>
                              severities.indexOf(catalog.get(a.id)!.severity) -
                              severities.indexOf(catalog.get(b.id)!.severity),
                          )
                          .slice(0, 5),
                      )
                    ) : (
                      <p className="notice">
                        No failed checks among {stats.passed} completed
                        evaluations.
                      </p>
                    )}
                  </section>
                </>
              )}
              <div className="panels">
                <section className="card">
                  <header>
                    <h2>Security controls</h2>
                    <button className="link" onClick={() => go("Controls")}>
                      View all <ArrowRight />
                    </button>
                  </header>
                  {services.map((s) => (
                    <button
                      className="line"
                      key={s}
                      onClick={() => go("Controls", s)}
                    >
                      <ServiceIcon service={s} />
                      <span className="grow">
                        {s === "CloudTrail"
                          ? "AWS CloudTrail"
                          : (s === "IAM" ? "AWS " : "Amazon ") + s}
                      </span>
                      <span className="count">
                        {controls.filter((c) => c.service === s).length} checks
                      </span>
                      <ChevronRight />
                    </button>
                  ))}
                </section>
                <section className="card recent">
                  <header>
                    <h2>Recent scans</h2>
                    <button className="link" onClick={() => go("Scan history")}>
                      History <ArrowRight />
                    </button>
                  </header>
                  {historyList(history.slice(0, 4))}
                </section>
              </div>
            </>
          )}
          {page === "Scan history" && (
            <section className="card">{historyList(history)}</section>
          )}
          {page === "Findings" && !report && emptyScan}
          {(page === "Controls" || (page === "Findings" && report)) && (
            <>
              <div className="filters">
                <div>
                  <Search />
                  <input
                    type="search"
                    placeholder={
                      page === "Controls"
                        ? "Search controls"
                        : "Search findings or resources"
                    }
                    value={query}
                    onChange={(e) => {
                      setQuery(e.target.value);
                      setIndex(0);
                    }}
                  />
                </div>
                {[
                  [filter, setFilter, [any, ...services]],
                  [severity, setSeverity, ["All severities", ...severities]],
                  ...(page === "Findings"
                    ? [[status, setStatus, ["All results", "Passed", "Failed"]]]
                    : []),
                ].map(([v, fn, options]: any) => (
                  <select
                    aria-label={options[0]}
                    key={options[0]}
                    value={v}
                    onChange={(e) => {
                      fn(e.target.value);
                      setIndex(0);
                    }}
                  >
                    {options.map((x: string) => (
                      <option key={x}>{x}</option>
                    ))}
                  </select>
                ))}
              </div>
              <section className="card">
                {page === "Controls"
                  ? controls
                      .filter((c) => match(c))
                      .map((c) => (
                        <div key={c.id}>
                          <button
                            className="line"
                            aria-expanded={expanded === c.id}
                            onClick={() =>
                              setExpanded(expanded === c.id ? "" : c.id)
                            }
                          >
                            <ServiceIcon service={c.service} />
                            <span className="grow">
                              <b>{c.title}</b>
                              <small>
                                {c.id} ·{" "}
                                {serviceNames[services.indexOf(c.service)]}
                              </small>
                            </span>
                            <span className={"badge " + c.severity}>
                              {c.severity}
                            </span>
                            <ChevronDown />
                          </button>
                          {expanded === c.id && (
                            <div className="fix">
                              <b>Remediation</b>
                              <p>{c.fix}</p>
                            </div>
                          )}
                        </div>
                      ))
                  : findings(rows.slice(index, index + 25))}
                {(page === "Controls"
                  ? !controls.some((c) => match(c))
                  : !rows.length) && (
                  <div className="empty">
                    <Search />
                    <h3>No matching results</h3>
                    <p>Try changing the search or filters.</p>
                  </div>
                )}
              </section>
              {page === "Findings" && rows.length > 0 && (
                <div className="bar">
                  <span>
                    {index + 1}–{Math.min(index + 25, rows.length)} of{" "}
                    {rows.length}
                  </span>
                  <button
                    aria-label="Previous"
                    disabled={!index}
                    onClick={() => setIndex(index - 25)}
                  >
                    <ChevronLeft />
                  </button>
                  <button
                    aria-label="Next"
                    disabled={index + 25 >= rows.length}
                    onClick={() => setIndex(index + 25)}
                  >
                    <ChevronRight />
                  </button>
                </div>
              )}
            </>
          )}
        </main>
      </div>
      {["CloudShell", "Import JSON", "Hosted scan"].includes(modal) && (
        <Scan initial={modal} close={() => setModal("")} open={open} />
      )}
      {modal === "privacy" && (
        <Modal title="Privacy & data" close={() => setModal("")}>
          <h3>Local workspace</h3>
          <p>
            Imported reports stay in this tab unless you save them. Saved
            reports use unencrypted browser storage on this origin. Anyone with
            access to this browser profile can read them.
          </p>
          <p>
            Up to 20 reports are retained, newest first, subject to browser
            limits. Delete individual reports in Scan history. Closing a report
            clears the active view.
          </p>
          <h3>Hosted scans</h3>
          <p>
            The server uses temporary AWS permissions to collect metadata and
            returns the assessment to your browser. Never enter AWS access keys
            here. Exported reports contain sensitive identifiers.
          </p>
        </Modal>
      )}
      {modal === "detail" && detail && (
        <Modal title={detail.c.title} close={() => setModal("")}>
          <p>
            {detail.c.id} · {detail.c.severity} severity · {detail.row?.status}
          </p>
          <h3>Resource</h3>
          <p>{detail.row?.resource}</p>
          <h3>Evidence</h3>
          <p>{detail.row?.evidence}</p>
          <h3>Remediation</h3>
          <p>{detail.c.fix}</p>
        </Modal>
      )}
      {modal === "export" && report && (
        <Modal title="Export assessment" close={() => setModal("")}>
          <p>
            Both formats include resource identifiers and collection errors.
            Store downloads securely.
          </p>
          <div className="actions">
            <button
              className="secondary"
              onClick={() => download(report, "json")}
            >
              <FileJson />
              JSON report
            </button>
            <button className="primary" onClick={() => download(report, "csv")}>
              <FileSpreadsheet />
              CSV with guidance
            </button>
          </div>
        </Modal>
      )}
      {modal === "delete" && pending && (
        <Modal title="Delete saved scan?" close={() => setModal("")}>
          <p>
            Remove {pending.account} · {formatDate(pending)} from this browser?
            This cannot be undone.
          </p>
          <button
            className="primary"
            onClick={() => {
              if (
                store(history.filter((r) => key(r) !== key(pending))) &&
                report &&
                key(report) === key(pending)
              )
                setReport(undefined);
              setModal("");
            }}
          >
            Delete scan
          </button>
        </Modal>
      )}
    </>
  );
}
export default App;
