import { key, parseReport, type Report } from "./model";
const storageKey = "cloudsentinel.history.v1";
export function load(): Report[] {
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey) ?? "[]");
    return Array.isArray(saved) ? saved.slice(0, 20).map(parseReport) : [];
  } catch {
    return [];
  }
}
export function persist(reports: Report[]) {
  if (reports.length) localStorage.setItem(storageKey, JSON.stringify(reports));
  else localStorage.removeItem(storageKey);
}
export function merge(reports: Report[], scan: Report) {
  return [scan, ...reports.filter((r) => key(r) !== key(scan))]
    .sort((a, b) => Date.parse(b.scannedAt) - Date.parse(a.scannedAt))
    .slice(0, 20);
}
