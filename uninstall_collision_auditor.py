#!/usr/bin/env python3
"""Intune Uninstall Collision Auditor (offline, read-only).

Ingests an exported list of app assignments (CSV or JSON) and flags
install/uninstall collisions before they remove an app users still need.

Inspired by a Dec 30, 2026 LinkedIn post by Vishal Kumar Mishra describing
Microsoft 365 Copilot disappearing because a Required Uninstall assignment
for the old "Microsoft 365 (Office)" Store app (9WZDNCRD29V9) shared the
package identity Microsoft.MicrosoftOfficeHub with Copilot. No text from
that post is reproduced here; the detection logic is original.

Offline only: this tool never connects to Microsoft Graph, Intune, or any
tenant, and changes nothing. Not live-tenant tested. Pilot first.
MIT licensed. Python standard library only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

__version__ = "0.1.0"

# ---------------------------------------------------------------------------
# Known alias families: different names/IDs that resolve to the same package.
# An uninstall aimed at one member can remove another member.
# ---------------------------------------------------------------------------
ALIAS_FAMILIES = [
    {
        "family": "microsoft-office-hub",
        "label": "Microsoft 365 (Office) / Microsoft 365 Copilot "
                 "(package Microsoft.MicrosoftOfficeHub)",
        "ids": {"9wz dncrd29v9".replace(" ", ""), "microsoft.microsoftofficehub"},
        "names": {
            "microsoft 365 (office)",
            "microsoft 365 office",
            "microsoft office hub",
            "microsoft 365 copilot",
            "microsoft 365 (copilot)",
        },
        "note": "The old Microsoft 365 (Office) Store app and Microsoft 365 "
                "Copilot share the package Microsoft.MicrosoftOfficeHub, so "
                "an uninstall of one can remove the other.",
    },
]

INSTALL_INTENTS = {"required", "available"}
UNINSTALL_INTENTS = {"uninstall"}

_INTENT_MAP = {
    "required": "required",
    "requiredinstall": "required",
    "install": "required",
    "required install": "required",
    "available": "available",
    "availableinstall": "available",
    "available install": "available",
    "uninstall": "uninstall",
    "requireduninstall": "uninstall",
    "required uninstall": "uninstall",
    "remove": "uninstall",
    "removal": "uninstall",
}

# Header aliases accepted in CSV / JSON exports (normalized: lowercase,
# non-alphanumerics stripped).
_FIELD_ALIASES = {
    "app_name": {"appname", "name", "displayname", "app", "application",
                 "applicationname", "title"},
    "package_id": {"packageid", "storeid", "appid", "id", "package",
                   "packagename", "storeappid", "wingetid", "bundleid"},
    "intent": {"intent", "assignmentintent", "assignmenttype", "type",
               "action", "installintent"},
    "group": {"group", "groupname", "target", "targetgroup", "assignedto",
              "assignmenttarget", "audience"},
}

_BROAD_GROUPS = {"", "all devices", "all users", "alldevices", "allusers",
                 "everyone", "*", "all"}


@dataclass
class Assignment:
    app_name: str
    package_id: str = ""
    intent: str = ""          # required | available | uninstall | raw value
    group: str = ""
    source_row: int = 0       # 1-based row/index in the input, for evidence

    @property
    def is_install(self) -> bool:
        return self.intent in INSTALL_INTENTS

    @property
    def is_uninstall(self) -> bool:
        return self.intent in UNINSTALL_INTENTS

    def describe(self) -> str:
        bits = [self.app_name or "(unnamed app)"]
        if self.package_id:
            bits.append(f"[{self.package_id}]")
        bits.append(f"intent={self.intent or 'unknown'}")
        bits.append(f"group={self.group or '(unspecified)'}")
        if self.source_row:
            bits.append(f"(row {self.source_row})")
        return " ".join(bits)


@dataclass
class Finding:
    severity: str             # critical | warning
    code: str
    title: str
    detail: str
    fix: str
    evidence: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------

def _norm_header(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).strip().lower())


def _norm_text(value) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _norm_id(value) -> str:
    return str(value or "").strip().lower()


def normalize_intent(value) -> str:
    raw = _norm_text(value)
    return _INTENT_MAP.get(raw, _INTENT_MAP.get(_norm_header(raw), raw))


def alias_family_for(assignment: Assignment):
    """Return the alias-family dict this assignment belongs to, or None."""
    pid = _norm_id(assignment.package_id)
    name = _norm_text(assignment.app_name)
    for family in ALIAS_FAMILIES:
        if pid and pid in family["ids"]:
            return family
        if name and name in family["names"]:
            return family
    return None


def _groups_overlap(a: str, b: str) -> bool:
    """True if two target groups could contain the same device/user.

    Conservative: unspecified or broad targets (All Devices / All Users)
    overlap everything. Group nesting/membership is NOT evaluated offline.
    """
    ga, gb = _norm_text(a), _norm_text(b)
    if ga in _BROAD_GROUPS or gb in _BROAD_GROUPS:
        return True
    return ga == gb


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

def _row_to_assignment(row: dict, index: int) -> Assignment:
    normalized = {_norm_header(k): v for k, v in row.items() if k is not None}
    values = {}
    for field_name, aliases in _FIELD_ALIASES.items():
        values[field_name] = ""
        for alias in aliases:
            if alias in normalized and str(normalized[alias]).strip():
                values[field_name] = str(normalized[alias]).strip()
                break
    return Assignment(
        app_name=values["app_name"],
        package_id=values["package_id"],
        intent=normalize_intent(values["intent"]),
        group=values["group"],
        source_row=index,
    )


def parse_assignments_text(text: str, fmt: str = "auto") -> list:
    """Parse CSV or JSON assignment export text into Assignment objects."""
    stripped = text.strip()
    if not stripped:
        return []
    if fmt == "auto":
        fmt = "json" if stripped[0] in "[{" else "csv"
    if fmt == "json":
        data = json.loads(stripped)
        if isinstance(data, dict):
            for key in ("assignments", "apps", "value", "items", "data"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                data = [data]
        if not isinstance(data, list):
            raise ValueError("JSON input must be a list of assignments "
                             "(or an object containing one).")
        return [_row_to_assignment(row, i + 1)
                for i, row in enumerate(data) if isinstance(row, dict)]
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV input has no header row.")
    return [_row_to_assignment(row, i + 2)  # +2: header is row 1
            for i, row in enumerate(reader)]


def parse_bloatware_text(text: str) -> list:
    """Parse a bloatware-removal list: .txt lines, CSV, or JSON.

    Returns a list of normalized identifiers/names the removal script or
    policy would strip (e.g. Microsoft.MicrosoftOfficeHub).
    """
    stripped = text.strip()
    if not stripped:
        return []
    entries = []
    if stripped[0] in "[{":
        data = json.loads(stripped)
        if isinstance(data, dict):
            for key in ("packages", "apps", "remove", "bloatware", "items"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                data = list(data.values())
        for item in data:
            if isinstance(item, dict):
                for key in ("package_id", "package", "name", "app_name", "id"):
                    if item.get(key):
                        entries.append(str(item[key]).strip())
                        break
            elif item:
                entries.append(str(item).strip())
    elif "," in stripped.splitlines()[0] and len(stripped.splitlines()) > 1 \
            and _norm_header(stripped.splitlines()[0].split(",")[0]) in (
                "packageid", "package", "name", "appname", "id", "app"):
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            values = [str(v).strip() for v in row.values() if v and str(v).strip()]
            if values:
                entries.append(values[0])
    else:
        for line in stripped.splitlines():
            line = line.strip().strip(",")
            if line and not line.startswith("#"):
                # Tolerate quoted PowerShell-style lists: "Pkg.Name",
                entries.append(line.strip('"').strip("'"))
    return [e for e in entries if e]


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def _collision_findings(installs, uninstalls, code, label, note=""):
    findings = []
    for un in uninstalls:
        for ins in installs:
            overlap = _groups_overlap(un.group, ins.group)
            severity = "critical" if overlap else "warning"
            scope = ("target groups overlap (or are broad/unspecified), so "
                     "the uninstall can remove the app from devices that "
                     "are supposed to have it"
                     if overlap else
                     "target groups look disjoint, which can be intentional "
                     "(scoped removal) — confirm no group nesting bridges them")
            detail = (f"{label}: an uninstall assignment and an install "
                      f"assignment point at the same package identity; "
                      f"{scope}.")
            if note:
                detail += f" {note}"
            findings.append(Finding(
                severity=severity,
                code=code,
                title=f"Install/uninstall collision — {label}",
                detail=detail,
                fix=("Remove or re-scope the uninstall assignment (check for "
                     "legacy 'remove the old app' assignments and bloatware "
                     "scripts), or exclude the install group from it. "
                     "Re-check after the next check-in cycle."),
                evidence=[f"UNINSTALL: {un.describe()}",
                          f"INSTALL:   {ins.describe()}"],
            ))
    return findings


def audit(assignments: list, bloatware: list | None = None) -> list:
    """Run all collision checks. Returns a list of Finding objects."""
    findings: list = []
    bloatware = bloatware or []

    usable = [a for a in assignments if a.app_name or a.package_id]
    unknown_intent = [a for a in usable
                      if not a.is_install and not a.is_uninstall]
    for a in unknown_intent:
        findings.append(Finding(
            severity="warning",
            code="unknown-intent",
            title=f"Unrecognized assignment intent — {a.app_name or a.package_id}",
            detail=(f"Intent '{a.intent or '(blank)'}' is not Required, "
                    "Available, or Uninstall, so this row was excluded from "
                    "collision checks."),
            fix="Fix the export so intent is Required / Available / Uninstall, then re-run.",
            evidence=[a.describe()],
        ))

    installs = [a for a in usable if a.is_install]
    uninstalls = [a for a in usable if a.is_uninstall]

    # 1) Exact Store/package ID with both install and uninstall intents.
    by_id_install = defaultdict(list)
    by_id_uninstall = defaultdict(list)
    for a in installs:
        if a.package_id:
            by_id_install[_norm_id(a.package_id)].append(a)
    for a in uninstalls:
        if a.package_id:
            by_id_uninstall[_norm_id(a.package_id)].append(a)
    exact_ids = set(by_id_install) & set(by_id_uninstall)
    for pid in sorted(exact_ids):
        findings.extend(_collision_findings(
            by_id_install[pid], by_id_uninstall[pid],
            code="same-id-install-uninstall",
            label=f"package ID {pid}",
        ))

    # 2) Known alias families (different name/ID, same underlying package).
    for family in ALIAS_FAMILIES:
        fam_installs = [a for a in installs if alias_family_for(a) is family]
        fam_uninstalls = [a for a in uninstalls if alias_family_for(a) is family]
        if fam_installs and fam_uninstalls:
            # Skip pairs already reported as exact-ID collisions.
            already = {(id(i), id(u)) for i in fam_installs
                       for u in fam_uninstalls
                       if i.package_id and u.package_id
                       and _norm_id(i.package_id) == _norm_id(u.package_id)
                       and _norm_id(i.package_id) in exact_ids}
            pair_installs = [i for i in fam_installs
                             if any((id(i), id(u)) not in already
                                    for u in fam_uninstalls)]
            pair_uninstalls = [u for u in fam_uninstalls
                               if any((id(i), id(u)) not in already
                                      for i in fam_installs)]
            if pair_installs and pair_uninstalls:
                findings.extend(_collision_findings(
                    pair_installs, pair_uninstalls,
                    code="alias-family-collision",
                    label=family["label"],
                    note=family["note"],
                ))
        elif fam_uninstalls and not fam_installs:
            for un in fam_uninstalls:
                findings.append(Finding(
                    severity="warning",
                    code="alias-uninstall-no-install",
                    title=f"Alias-family uninstall with no matching install — {family['label']}",
                    detail=("An uninstall targets a package identity shared "
                            "with another app. No install for that family is "
                            "in this export, but if the sibling app is "
                            "deployed another way (preinstalled, Company "
                            "Portal, another assignment source), this "
                            f"uninstall can still remove it. {family['note']}"),
                    fix=("Confirm nothing in the estate needs the sibling app "
                         "before keeping this uninstall assignment."),
                    evidence=[f"UNINSTALL: {un.describe()}"],
                ))

    # 3) Same app name with both intents but no shared ID (possible rename).
    by_name_install = defaultdict(list)
    by_name_uninstall = defaultdict(list)
    for a in installs:
        if a.app_name:
            by_name_install[_norm_text(a.app_name)].append(a)
    for a in uninstalls:
        if a.app_name:
            by_name_uninstall[_norm_text(a.app_name)].append(a)
    for name in sorted(set(by_name_install) & set(by_name_uninstall)):
        pair_installs = [a for a in by_name_install[name]
                         if not (a.package_id
                                 and _norm_id(a.package_id) in exact_ids)]
        pair_uninstalls = [a for a in by_name_uninstall[name]
                           if not (a.package_id
                                   and _norm_id(a.package_id) in exact_ids)]
        if pair_installs and pair_uninstalls:
            findings.extend(_collision_findings(
                pair_installs, pair_uninstalls,
                code="same-name-install-uninstall",
                label=f"app name '{name}' (IDs differ or are missing)",
            ))

    # 4) Bloatware-removal list entries matching assigned apps.
    if bloatware:
        bloat_norm = {_norm_id(b): b for b in bloatware}
        bloat_names = {_norm_text(b): b for b in bloatware}
        for a in installs:
            hit = None
            if a.package_id and _norm_id(a.package_id) in bloat_norm:
                hit = bloat_norm[_norm_id(a.package_id)]
            elif a.app_name and _norm_text(a.app_name) in bloat_names:
                hit = bloat_names[_norm_text(a.app_name)]
            else:
                family = alias_family_for(a)
                if family:
                    for entry in bloatware:
                        if _norm_id(entry) in family["ids"] or \
                                _norm_text(entry) in family["names"]:
                            hit = entry
                            break
            if hit:
                severity = "critical" if a.intent == "required" else "warning"
                findings.append(Finding(
                    severity=severity,
                    code="bloatware-matches-assigned-app",
                    title=f"Bloatware list removes an assigned app — {a.app_name}",
                    detail=(f"Bloatware-removal entry '{hit}' matches an app "
                            f"assigned as {a.intent}. The removal script/"
                            "policy and the assignment will fight: install, "
                            "remove, reinstall, remove."),
                    fix=("Take the entry off the bloatware-removal list, or "
                         "stop assigning the app. Check legacy debloat "
                         "scripts for stale package names."),
                    evidence=[f"BLOATWARE ENTRY: {hit}",
                              f"INSTALL:         {a.describe()}"],
                ))

    # 5) Duplicate assignments (same app + group + intent repeated).
    seen = defaultdict(list)
    for a in usable:
        key = (_norm_id(a.package_id) or _norm_text(a.app_name),
               _norm_text(a.group), a.intent)
        seen[key].append(a)
    for key, rows in sorted(seen.items()):
        if len(rows) > 1 and key[2] in INSTALL_INTENTS | UNINSTALL_INTENTS:
            findings.append(Finding(
                severity="warning",
                code="duplicate-assignment",
                title=f"Duplicate assignment — {rows[0].app_name or rows[0].package_id}",
                detail=(f"The same app, group, and intent "
                        f"({key[2]}) appears {len(rows)} times. Duplicates "
                        "usually mean a stale assignment was never cleaned "
                        "up, and they make later intent changes easy to miss."),
                fix="Keep one assignment per app/group/intent; delete the stale copies.",
                evidence=[r.describe() for r in rows],
            ))

    # 6) Conflicting assignments: same app + same group, install AND
    #    uninstall (even if IDs/names differ slightly, group scope clashes).
    by_app_group = defaultdict(lambda: {"install": [], "uninstall": []})
    for a in usable:
        key = (_norm_id(a.package_id) or _norm_text(a.app_name),
               _norm_text(a.group))
        if a.is_install:
            by_app_group[key]["install"].append(a)
        elif a.is_uninstall:
            by_app_group[key]["uninstall"].append(a)
    for (app_key, group_key), sides in sorted(by_app_group.items()):
        if sides["install"] and sides["uninstall"]:
            # Exact-ID and same-name checks already cover most of these;
            # only report when neither fired (e.g. ID on one side only).
            covered = any(
                f.code in ("same-id-install-uninstall",
                           "same-name-install-uninstall",
                           "alias-family-collision")
                and any(sides["uninstall"][0].describe() in ev
                        for ev in f.evidence)
                for f in findings)
            if not covered:
                findings.append(Finding(
                    severity="critical",
                    code="conflicting-assignment-same-group",
                    title=f"Conflicting intents for same group — {app_key}",
                    detail=("The same app is both installed and uninstalled "
                            f"for group '{group_key or '(unspecified)'}'. "
                            "Whichever assignment wins on a given check-in "
                            "decides whether users keep the app."),
                    fix="Pick one intent for this group; remove or re-scope the other assignment.",
                    evidence=[f"UNINSTALL: {u.describe()}"
                              for u in sides["uninstall"]]
                             + [f"INSTALL:   {i.describe()}"
                                for i in sides["install"]],
                ))

    order = {"critical": 0, "warning": 1}
    findings.sort(key=lambda f: (order.get(f.severity, 2), f.code, f.title))
    return findings


def verdict_for(findings: list) -> str:
    if any(f.severity == "critical" for f in findings):
        return "NO-GO"
    if findings:
        return "REVIEW"
    return "GO"


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def build_report(assignments, findings, source_name="", bloatware_count=0):
    verdict = verdict_for(findings)
    return {
        "tool": "intune-uninstall-collision-auditor",
        "version": __version__,
        "offline": True,
        "read_only": True,
        "live_tenant_tested": False,
        "source": source_name,
        "assignments_checked": len(assignments),
        "bloatware_entries_checked": bloatware_count,
        "verdict": verdict,
        "counts": {
            "critical": sum(1 for f in findings if f.severity == "critical"),
            "warning": sum(1 for f in findings if f.severity == "warning"),
        },
        "findings": [asdict(f) for f in findings],
    }


def render_text(report: dict) -> str:
    lines = [
        "Intune Uninstall Collision Auditor "
        f"v{report['version']} (offline, read-only, not live-tenant tested)",
        f"Source: {report['source'] or '(stdin)'}",
        f"Assignments checked: {report['assignments_checked']}"
        + (f" | Bloatware entries checked: {report['bloatware_entries_checked']}"
           if report["bloatware_entries_checked"] else ""),
        "",
        f"VERDICT: {report['verdict']}  "
        f"({report['counts']['critical']} critical, "
        f"{report['counts']['warning']} warning)",
    ]
    if report["verdict"] == "GO":
        lines.append("No install/uninstall collisions found in this export. "
                     "Pilot first; group nesting was not evaluated.")
    for i, f in enumerate(report["findings"], 1):
        lines += [
            "",
            f"{i}. [{f['severity'].upper()}] {f['title']}  ({f['code']})",
            f"   {f['detail']}",
            f"   Fix: {f['fix']}",
        ]
        lines += [f"   - {ev}" for ev in f["evidence"]]
    lines += [
        "",
        "Offline audit only — nothing was connected to or changed in any "
        "tenant. Verify in a pilot group before acting on findings.",
    ]
    return "\n".join(lines) + "\n"


def render_markdown(report: dict) -> str:
    lines = [
        "# Intune Uninstall Collision Audit",
        "",
        f"- **Verdict:** {report['verdict']} "
        f"({report['counts']['critical']} critical, "
        f"{report['counts']['warning']} warning)",
        f"- **Source:** {report['source'] or '(stdin)'}",
        f"- **Assignments checked:** {report['assignments_checked']}",
    ]
    if report["bloatware_entries_checked"]:
        lines.append("- **Bloatware entries checked:** "
                     f"{report['bloatware_entries_checked']}")
    lines += [
        "- **Mode:** offline, read-only, not live-tenant tested — pilot first",
        "",
    ]
    if not report["findings"]:
        lines.append("No install/uninstall collisions found in this export. "
                     "Group nesting/membership was not evaluated.")
    for i, f in enumerate(report["findings"], 1):
        lines += [
            f"## {i}. [{f['severity'].upper()}] {f['title']}",
            "",
            f"`{f['code']}`",
            "",
            f["detail"],
            "",
            f"**Fix:** {f['fix']}",
            "",
            "**Evidence:**",
            "",
        ]
        lines += [f"- {ev}" for ev in f["evidence"]]
        lines.append("")
    lines.append("---")
    lines.append("Generated offline by intune-uninstall-collision-auditor "
                 f"v{report['version']}. Nothing was connected to or changed "
                 "in any tenant.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline audit of Intune app assignments for "
                    "install/uninstall collisions (CSV/JSON export in, "
                    "GO / REVIEW / NO-GO verdict out). Read-only; connects "
                    "to nothing.")
    parser.add_argument("input", nargs="?",
                        help="Assignments export (.csv or .json). "
                             "Omit or use '-' to read stdin.")
    parser.add_argument("--bloatware-list",
                        help="Optional bloatware-removal list (.txt, .csv, "
                             "or .json) to check against assigned apps.")
    parser.add_argument("--format", choices=("text", "json", "markdown"),
                        default="text", help="Console output format.")
    parser.add_argument("--json-out", help="Also write the JSON report here.")
    parser.add_argument("--md-out", help="Also write the Markdown report here.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        if args.input and args.input != "-":
            text = Path(args.input).read_text(encoding="utf-8-sig")
            source = args.input
            fmt = "json" if args.input.lower().endswith(".json") else \
                  "csv" if args.input.lower().endswith(".csv") else "auto"
        else:
            text = sys.stdin.read()
            source = "(stdin)"
            fmt = "auto"
        assignments = parse_assignments_text(text, fmt)
        bloatware = []
        if args.bloatware_list:
            bloatware = parse_bloatware_text(
                Path(args.bloatware_list).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: could not read input: {exc}", file=sys.stderr)
        return 3

    findings = audit(assignments, bloatware)
    report = build_report(assignments, findings, source, len(bloatware))

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(render_markdown(report), end="")
    else:
        print(render_text(report), end="")

    try:
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.md_out:
            Path(args.md_out).write_text(
                render_markdown(report), encoding="utf-8")
    except OSError as exc:
        print(f"error: could not write report: {exc}", file=sys.stderr)
        return 3

    return {"GO": 0, "REVIEW": 1, "NO-GO": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
