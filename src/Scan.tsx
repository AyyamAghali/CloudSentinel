import { useState, useRef, useEffect, type ReactNode } from "react";
import {
  X,
  Copy,
  Check,
  Upload,
  ArrowUpRight,
  ShieldCheck,
  Terminal,
  KeyRound,
  Download,
} from "lucide-react";
import { parseReport, type Report } from "./model";
declare const __SCANNER_SHA__: string;
export const repo = "https://github.com/AyyamAghali/CloudSentinel";
export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={dialog}
      aria-label={title}
      onCancel={close}
      onClick={(e) => {
        if (e.target === dialog.current) close();
      }}
    >
      <article>
        <header>
          <h2>{title}</h2>
          <button className="icon" aria-label="Close" onClick={close}>
            <X />
          </button>
        </header>
        {children}
      </article>
    </dialog>
  );
}
export function Scan({
  close,
  open,
  initial,
}: {
  close: () => void;
  open: (r: Report, save: boolean) => void;
  initial: string;
}) {
  const [mode, setMode] = useState(initial),
    [save, setSave] = useState(false),
    [err, setErr] = useState(""),
    [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false),
    [region, setRegion] = useState("eu-central-1");
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  const valid = /^[a-z]{2}(-[a-z]+){1,3}-\d{1,2}$/.test(region);
  const cmd =
    "curl -fsSLo scanner.py " +
    location.origin +
    '/scanner.py &&\necho "' +
    __SCANNER_SHA__ +
    '  scanner.py" | sha256sum -c - &&\npython3 scanner.py --region ' +
    (valid ? region : "REGION") +
    ' --output "cloudsentinel-$(date +%s).json"';
  async function read(file?: File) {
    if (!file) return;
    try {
      if (file.size > 16 * 1024 * 1024) throw Error();
      open(parseReport(JSON.parse(await file.text())), save);
    } catch {
      setErr(
        "Invalid report. Choose a CloudSentinel v1 JSON file up to 16 MB.",
      );
    }
  }
  async function run(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const token = String(new FormData(form).get("token")).trim();
    form.reset();
    setBusy(true);
    setErr("");
    const controller = new AbortController();
    request.current = controller;
    const timer = setTimeout(() => controller.abort(), 125000);
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { Authorization: "Bearer " + token },
        cache: "no-store",
        redirect: "error",
        signal: controller.signal,
      });
      if (!response.headers.get("content-type")?.includes("application/json"))
        throw Error();
      const body = await response.json();
      if (!response.ok) {
        setErr(body.error || "Scan failed.");
        return;
      }
      open(parseReport(body), save);
    } catch {
      setErr(
        "Scan could not finish. Check the hosted endpoint or use CloudShell.",
      );
    } finally {
      clearTimeout(timer);
      setBusy(false);
    }
  }
  return (
    <Modal title="New security scan" close={close}>
      <div className="tabs">
        {["CloudShell", "Import JSON", "Hosted scan"].map((m) => (
          <button
            key={m}
            disabled={busy}
            className={mode === m ? "active" : ""}
            onClick={() => {
              setMode(m);
              setErr("");
            }}
          >
            {m}
          </button>
        ))}
      </div>
      {mode === "CloudShell" ? (
        <>
          <h3>1. Open your AWS environment</h3>
          <p>
            Sign in to the account you own or administer. Open{" "}
            <a
              href="https://console.aws.amazon.com/cloudshell/home"
              target="_blank"
              rel="noreferrer"
            >
              AWS CloudShell <ArrowUpRight />
            </a>{" "}
            using a role with the{" "}
            <a href="/read-only-policy.json" download>
              read-only permissions
            </a>
            .
          </p>
          <label>
            AWS region
            <input
              value={region}
              onChange={(e) => {
                setRegion(e.target.value);
                setCopied(false);
              }}
              spellCheck={false}
            />
          </label>
          <h3>2. Run the collector</h3>
          <p>
            Review the{" "}
            <a href="/scanner.py" download>
              Python scanner <Download />
            </a>{" "}
            before running it. This command verifies the download and reads
            configuration metadata.
          </p>
          <pre>{cmd}</pre>
          <button
            className="secondary"
            disabled={!valid}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(cmd);
                setCopied(true);
              } catch {
                setErr("Select and copy the command manually.");
              }
            }}
          >
            {copied ? <Check /> : <Copy />}
            {copied ? "Copied" : "Copy command"}
          </button>
          <h3>3. Bring the report here</h3>
          <p>
            In CloudShell, choose Actions → Download file and enter the JSON
            filename printed by the scanner. Treat it as sensitive.
          </p>
          <button
            className="primary"
            onClick={() => {
              setMode("Import JSON");
              setErr("");
            }}
          >
            <Upload />
            Import report
          </button>
        </>
      ) : (
        <>
          <label className="check">
            <input
              type="checkbox"
              checked={save}
              onChange={(e) => setSave(e.target.checked)}
            />
            Save this report in this browser for future comparisons
          </label>
          {mode === "Import JSON" ? (
            <>
              <label
                className="drop"
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  read(e.dataTransfer.files[0]);
                }}
              >
                <Upload />
                <b>Drop a report or choose a file</b>
                <span>CloudSentinel JSON · up to 16 MB</span>
                <input
                  aria-label="Choose report"
                  type="file"
                  accept=".json,application/json"
                  onChange={(e) => {
                    read(e.target.files?.[0]);
                    e.target.value = "";
                  }}
                />
              </label>
              <p>
                <ShieldCheck /> Imported reports are processed in this browser.
                No report data is uploaded.
              </p>
            </>
          ) : (
            <form onSubmit={run}>
              <h3>
                <KeyRound /> Workspace owner access
              </h3>
              <p>
                Requires an administrator-configured AWS role and scan token.{" "}
                <a
                  href={repo + "#hosted-scans"}
                  target="_blank"
                  rel="noreferrer"
                >
                  Setup instructions <ArrowUpRight />
                </a>
              </p>
              <label>
                Workspace scan token
                <input
                  type="password"
                  autoComplete="off"
                  name="token"
                  required
                  placeholder="Never enter AWS credentials"
                  pattern="[a-f0-9]{64}"
                />
              </label>
              <p>
                The token is sent only to this deployment and is never saved by
                the app.
              </p>
              <button className="primary" disabled={busy}>
                <Terminal />
                {busy ? "Scanning AWS…" : "Run hosted scan"}
              </button>
            </form>
          )}
        </>
      )}
      {err && <p role="alert">{err}</p>}
    </Modal>
  );
}
