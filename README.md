# Intune Uninstall Collision Auditor

**Offline, read-only. Not live-tenant tested. Pilot first.**

An app keeps disappearing after deployment, with no obvious error. One
classic cause: a legacy **Required Uninstall** assignment aimed at an old
app whose Store/package identity now belongs to a different, current app —
so Intune faithfully removes the app users are supposed to have, every
check-in cycle.

This tool audits an exported list of your app assignments and flags those
collisions before your users find them.

> Inspired by a Dec 30, 2026 LinkedIn post by **Vishal Kumar Mishra**
> describing Microsoft 365 Copilot vanishing because an uninstall
> assignment for the old "Microsoft 365 (Office)" Store app
> (`9WZDNCRD29V9`) shared the package `Microsoft.MicrosoftOfficeHub` with
> Copilot. Credit to him for surfacing the pattern; the tool and its
> wording are original.

## What it checks

Input: a CSV or JSON export of app assignments — app name, Store/package
ID, assignment intent (Required / Available / Uninstall), target group.

1. **Same Store/package ID, both intents** — an install and an uninstall
   pointing at the identical ID.
2. **Known alias families** — different names/IDs that resolve to the same
   underlying package (built in: `9WZDNCRD29V9` /
   `Microsoft.MicrosoftOfficeHub` = Microsoft 365 (Office) vs Microsoft 365
   Copilot). An uninstall in the family with no matching install is also
   flagged for review, since the sibling app may arrive another way.
3. **Bloatware-removal lists** — optionally pass your debloat script's
   package list; any entry matching a Required/Available app is flagged
   (install → remove → reinstall loops).
4. **Duplicate assignments** — same app + group + intent repeated, usually
   a stale assignment nobody cleaned up.
5. **Conflicting assignments** — same app installed and uninstalled for
   the same group.

Group scope matters: collisions whose target groups overlap (or are
broad/unspecified, e.g. All Devices) are **critical**; clearly disjoint
groups are downgraded to a **warning**, since scoped removal can be
intentional. Group nesting/membership is not evaluated offline — confirm
disjoint really means disjoint.

## Verdict

- **GO** — no collisions found in the export.
- **REVIEW** — warnings only; confirm intent before shipping.
- **NO-GO** — at least one critical collision; fix before rollout.

Exit codes: `0` GO, `1` REVIEW, `2` NO-GO, `3` input/output error — so it
can gate a change pipeline.

## Usage

Python 3.10+, standard library only. No tenant connection, no Graph, no
credentials, nothing changed anywhere.

```bash
# Audit a CSV export
python3 uninstall_collision_auditor.py examples/assignments-sample.csv

# JSON export + bloatware list, write JSON and Markdown reports
python3 uninstall_collision_auditor.py examples/assignments-sample.json \
    --bloatware-list examples/bloatware-sample.txt \
    --json-out report.json --md-out report.md

# Pipe an export in, get JSON out
cat assignments.csv | python3 uninstall_collision_auditor.py --format json
```

Accepted column names are flexible (`app_name`/`name`/`display_name`,
`store_id`/`package_id`/`id`, `intent`/`assignment_intent`,
`group`/`target`/`assigned_to`, …) and intents like `Required Uninstall`
are normalized automatically.

### Preparing an export

Export or transcribe your app assignments from the Intune admin center
(Apps → each app → Assignments), or from whatever inventory/reporting you
already keep, into the four columns above. Include the Store/package ID
where you have it — alias detection is strongest with IDs, and falls back
to app names when IDs are missing. The sample files in `examples/` show
the exact shape; `assignments-sample.csv` deliberately contains the
Copilot/Office collision and returns NO-GO, `assignments-clean.csv`
returns GO.

## Honest limits

- **Offline and read-only.** It reads the file you give it and prints a
  report. It never connects to Intune or Microsoft Graph and cannot
  remove or change any assignment.
- **Not live-tenant tested.** Built and unit-tested against sample
  exports only. Pilot first: run it on a copy of your assignments, sanity
  check findings against the portal, then act.
- It can only see what's in the export. Assignments from other sources
  (preinstalled apps, Company Portal, scripts, other MDM) are invisible
  unless you include them — which is why a lone alias-family uninstall is
  still flagged for review.
- Group nesting, filters, and exclusions are not evaluated. A "disjoint"
  warning still needs a human to confirm the groups truly don't overlap.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see `LICENSE`.

Part of The Endpoint Admin toolkit by EndpointAdm. Feedback and
missing-check ideas welcome via GitHub issues once published.
