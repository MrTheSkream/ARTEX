// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  label: string;
  inherited: boolean;
};

// Only kinds the worker's egress allowlist reads (company, domain, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
      return row.domain ? { kind: row.kind, value: row.domain } : null;
    case "ip":
    case "cidr":
      return row.net ? { kind: row.kind, value: row.net } : null;
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// --- Coverage helpers: mirror the egress allowlist (db/task_scope_egress.go) so a
// pending row that an approved entry ALREADY grants egress for is not shown as
// pending. The old code keyed coverage on `${kind}:${value}`, so an operator's
// approved kind='cidr' 10.0.0.1/32 never matched the agent's duplicate kind='ip'
// 10.0.0.1/32 and the banner stayed up. These checks only ever hide a row that is
// genuinely covered (exact, IPv4 CIDR containment, or domain suffix); anything
// unparseable falls back to exact string match, so they never hide more than is real.

function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const b = Number(part);
    if (b > 255) return null;
    n = n * 256 + b;
  }
  return n >>> 0;
}

// Parse an ip/cidr value into an IPv4 network base + prefix bits. null for IPv6 or
// anything unparseable (caller then uses exact-string equality only).
function parseIPv4Net(net: string): { base: number; bits: number } | null {
  const slash = net.indexOf("/");
  const addr = slash >= 0 ? net.slice(0, slash) : net;
  const v4 = ipv4ToInt(addr);
  if (v4 === null) return null;
  const bits = slash >= 0 ? Number(net.slice(slash + 1)) : 32;
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { base: (v4 & mask) >>> 0, bits };
}

// Does an approved ip/cidr entry grant egress for a candidate ip/cidr entry?
// True when the candidate's network falls entirely inside the approved prefix.
function netCovers(approvedNet: string, candidateNet: string): boolean {
  if (approvedNet === candidateNet) return true; // exact (also the only IPv6 match we claim)
  const a = parseIPv4Net(approvedNet);
  const c = parseIPv4Net(candidateNet);
  if (!a || !c) return false; // non-IPv4: already handled by the exact check above
  if (c.bits < a.bits) return false; // candidate is wider than the approval → not covered
  const mask = a.bits === 0 ? 0 : (0xffffffff << (32 - a.bits)) >>> 0;
  return ((c.base & mask) >>> 0) === a.base;
}

// Does an approved domain entry grant egress for a candidate domain? True when the
// candidate equals it or is a subdomain of it (egress domainAllowed suffix match).
function domainCovers(approvedDomain: string, candidateDomain: string): boolean {
  const a = approvedDomain.toLowerCase().replace(/\.$/, "");
  const c = candidateDomain.toLowerCase().replace(/\.$/, "");
  return !!a && (c === a || c.endsWith("." + a));
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go);
// an approved row inherited from a source task grants nothing, so it must not mask a pending
// own row. A pending row is dropped only when an own approved row genuinely covers it.
export function pendingScopeApprovals(rows: TaskScopeRow[], taskId: string): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approvedCompanies = new Set<string>();
  const approvedDomains: string[] = [];
  const approvedNets: string[] = [];
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    if (target.kind === "company") approvedCompanies.add(target.value);
    else if (target.kind === "root_domain" || target.kind === "subdomain") approvedDomains.push(target.value);
    else approvedNets.push(target.value); // ip | cidr
  }
  const isCovered = (target: { kind: TaskScopeRow["kind"]; value: string }): boolean => {
    if (target.kind === "company") return approvedCompanies.has(target.value);
    if (target.kind === "root_domain" || target.kind === "subdomain")
      return approvedDomains.some((d) => domainCovers(d, target.value));
    return approvedNets.some((n) => netCovers(n, target.value)); // ip | cidr
  };
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = `${target.kind}:${target.value}`;
    if (isCovered(target) || seen.has(key)) continue;
    seen.add(key);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      label: [row.domain, row.net, row.value, row.company_name].find(Boolean) ?? target.value,
      inherited: row.task_id !== ownTaskID,
    });
  }
  return pending;
}
