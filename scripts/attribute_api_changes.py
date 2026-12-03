#!/usr/bin/env python3
"""
Post-hoc attribution of sensitive API changes across project history.

Aggregates attribution totals from Theo's stats.json and reads per-API
addition badges from Theo's changes.html for CVE correlation.

Usage:
    python3 attribute_api_changes.py [<reports_base_dir>] [--output <dir>]
        [--history-base <dir>]
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path


REPORTS_BASE = Path("/scratch/yogya/client-results/history")

CAUSES = [
    "CLIENT_INITIATED",
    "CLIENT_INITIATED_INDIRECT",
    "DEP_INITIATED",
    "DEP_INITIATED_INDIRECT",
    "INDIRECT_DEP_INITIATED",
    "UNKNOWN_INITIATION",
]

CRITICALITY = {
    "CLIENT_INITIATED": 1,
    "CLIENT_INITIATED_INDIRECT": 2,
    "DEP_INITIATED": 3,
    "DEP_INITIATED_INDIRECT": 3,
    "INDIRECT_DEP_INITIATED": 4,
    "UNKNOWN_INITIATION": 0,
}

ROOT_CAUSE_CLASSES = {
    cause.lower().replace("_", "-"): cause for cause in CAUSES
}


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def dep_ga(dep_key):
    """Extract groupId:artifactId from groupId:artifactId:version."""
    parts = dep_key.split(":")
    return ":".join(parts[:2]) if len(parts) >= 2 else dep_key


class TheoChangesParser(HTMLParser):
    """Extract dependency-level API addition badges from Theo changes.html."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.dependencies = []
        self.additions = []
        self.current_api = None
        self.gav_capture = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = set((attrs.get("class") or "").split())

        if tag == "details" and "dependency" in classes:
            self.dependencies.append({
                "gav": "", "nested_details": 0, "rootCause": None,
            })
        elif tag == "details" and self.dependencies:
            self.dependencies[-1]["nested_details"] += 1
            if "sensitive-api" in classes:
                direction = "ADDED" if "added" in classes else (
                    "REMOVED" if "removed" in classes else None)
                if direction:
                    self.current_api = {
                        "direction": direction, "rootCause": None,
                        "sensitiveApi": "", "capture_api": True,
                        "container": "details", "accessType": None,
                    }

        if tag == "span" and "dep-gav" in classes and self.dependencies:
            self.gav_capture = self.dependencies[-1]

        if tag == "div" and "api-entry" in classes and self.dependencies:
            direction = "ADDED" if "added" in classes else (
                "REMOVED" if "removed" in classes else None)
            if direction:
                self.current_api = {"direction": direction, "rootCause": None,
                                    "sensitiveApi": "", "capture_api": True,
                                    "container": "div", "accessType": None}

        if tag == "span" and self.current_api:
            if "root-cause" in classes:
                self.current_api["rootCause"] = self._root_cause(classes)
                self.current_api["capture_api"] = False
            elif "access-type" in classes:
                self.current_api["accessType"] = "DIRECT" if "direct" in classes else "INDIRECT"
                self.current_api["capture_api"] = False
        elif tag == "span" and "root-cause" in classes and self.dependencies:
            # Theo puts the badge on the dependency summary for entirely new
            # dependencies; their API rows have no individual root-cause badge.
            self.dependencies[-1]["rootCause"] = self._root_cause(classes)

    @staticmethod
    def _root_cause(classes):
        return next((ROOT_CAUSE_CLASSES[c] for c in classes
                     if c in ROOT_CAUSE_CLASSES), None)

    def handle_data(self, data):
        if self.gav_capture is not None:
            self.gav_capture["gav"] += data
        if self.current_api and self.current_api["capture_api"]:
            self.current_api["sensitiveApi"] += data

    def handle_endtag(self, tag):
        if tag == "span" and self.gav_capture is not None:
            self.gav_capture = None

        if (tag == "summary" and self.current_api
                and self.current_api["container"] == "details"):
            self._finish_api()

        if (tag == "div" and self.current_api
                and self.current_api["container"] == "div"):
            self._finish_api()

        if tag == "details" and self.dependencies:
            if self.dependencies[-1]["nested_details"]:
                self.dependencies[-1]["nested_details"] -= 1
            else:
                self.dependencies.pop()

    def _finish_api(self):
        api = self.current_api
        self.current_api = None
        dependency = self.dependencies[-1] if self.dependencies else {}
        gav = dependency.get("gav", "").strip()
        if not gav:
            return
        api_name = re.sub(r"^\s*[+-]\s*", "", api["sensitiveApi"]).strip()
        root_cause = api["rootCause"] or dependency.get("rootCause")
        access_type = api.get("accessType")
        if root_cause == "CLIENT_INITIATED" and access_type == "INDIRECT":
            root_cause = "CLIENT_INITIATED_INDIRECT"
        elif root_cause == "DEP_INITIATED" and access_type == "INDIRECT":
            root_cause = "DEP_INITIATED_INDIRECT"
        self.additions.append({
            "direction": api["direction"],
            "depGa": dep_ga(gav),
            "rootCause": root_cause,
            "criticality": CRITICALITY.get(root_cause, 0),
            "sensitiveApi": api_name,
        })


def load_theo_additions(changes_path):
    """Read added API attribution badges from a Theo changes.html report."""
    try:
        parser = TheoChangesParser()
        parser.feed(changes_path.read_text(encoding="utf-8"))
        return parser.additions
    except OSError:
        return []


def analyze_project(project_dir, history_dir=None):
    """Aggregate Theo stats and read API addition badges for one project."""
    name = project_dir.name
    timeline_data = load_json(project_dir / "timeline_data.json")
    if not timeline_data:
        print(f"  Skipping {name}: no timeline_data.json")
        return None

    timeline = timeline_data.get("timeline", [])
    if len(timeline) < 2:
        print(f"  Skipping {name}: fewer than 2 commits")
        return None

    modules = timeline_data.get("modules", ["."])
    history_dir = history_dir or project_dir

    transitions = []
    summary = defaultdict(int)
    summary["totalAdditions"] = 0
    summary["totalRemovals"] = 0

    for cause in CAUSES:
        summary[cause] = 0

    for index, curr_entry in enumerate(timeline[1:], start=1):
        curr_sha = curr_entry.get("sha", "")
        commit_key = curr_sha[:8]
        prev_sha = timeline[index - 1].get("sha", "")[:8]
        commit_changes = {}
        commit_removals = set()

        for module in modules:
            report_dir = history_dir / commit_key / module
            module_reach = curr_entry.get("reachability", {}).get(module, {})
            callers_by_api = defaultdict(set)
            for relation in module_reach.get("apiDepCallers", []):
                owner = relation.get("dep", "")
                owner_ga = dep_ga(owner)
                api_name = relation.get("sensitiveApi", "").split("(", 1)[0]
                caller_gav = relation.get("depCallerGav")
                if owner_ga and api_name and caller_gav:
                    callers_by_api[(owner_ga, api_name)].add(caller_gav)

            # Theo owns attribution classification and totals; aggregate its stats.
            stats = load_json(report_dir / "stats.json") or {}
            for cause, count in stats.get("attribution", {}).items():
                if cause in CAUSES:
                    summary[cause] += count

            # Parse only Theo's additions and badges for commit/dependency matching.
            for change in load_theo_additions(report_dir / "changes.html"):
                if change["direction"] != "ADDED":
                    commit_removals.add((change["depGa"], change["sensitiveApi"]))
                    continue
                change["depCallerGavs"] = sorted(callers_by_api.get(
                    (change["depGa"], change["sensitiveApi"].split("(", 1)[0]),
                    set()))
                key = (change["depGa"], change["sensitiveApi"])
                existing = commit_changes.setdefault(key, change)
                existing["depCallerGavs"] = sorted(
                    set(existing.get("depCallerGavs", []))
                    | callers_by_api.get(
                        (change["depGa"],
                         change["sensitiveApi"].split("(", 1)[0]), set()))

        changes = list(commit_changes.values())
        summary["totalAdditions"] += len(changes)
        summary["totalRemovals"] += len(commit_removals)
        transitions.append({
            "prevSha": prev_sha,
            "currSha": commit_key,
            "date": curr_entry.get("date", ""),
            "changes": changes,
        })

    return {
        "project": name,
        "transitions": transitions,
        "summary": dict(summary),
    }


def generate_html(all_results, out_path):
    """Generate a summary HTML report across all projects."""
    totals = defaultdict(int)
    per_project = {}

    for result in all_results:
        name = result["project"]
        s = result["summary"]
        per_project[name] = s
        for cause in CAUSES:
            totals[cause] += s.get(cause, 0)
        totals["totalAdditions"] += s.get("totalAdditions", 0)
        totals["totalRemovals"] += s.get("totalRemovals", 0)

    grand_total = sum(totals.get(c, 0) for c in CAUSES)

    # Totals table rows
    total_rows = ""
    for cause in CAUSES:
        count = totals.get(cause, 0)
        pct = round(count / grand_total * 100, 1) if grand_total else 0
        total_rows += (f"<tr><td>{cause}</td><td>{count}</td>"
                       f"<td>{pct}%</td></tr>\n")

    # Per-project table rows
    proj_rows = ""
    for name in sorted(per_project.keys()):
        s = per_project[name]
        cells = "".join(f"<td>{s.get(c, 0)}</td>" for c in CAUSES)
        proj_total = sum(s.get(c, 0) for c in CAUSES)
        proj_rows += (f"<tr><td class='mono'>{_esc(name)}</td>"
                      f"{cells}<td><b>{proj_total}</b></td></tr>\n")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Attribution Analysis</title>
<style>
:root {{
    --bg: #fafafa; --fg: #1a1a1a; --card: #fff; --border: #e0e0e0;
    --muted: #666;
}}
@media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
        --bg: #181a1b; --fg: #d4d4d4; --card: #232526; --border: #3a3a3a;
        --muted: #999;
    }}
}}
:root[data-theme="dark"] {{
    --bg: #181a1b; --fg: #d4d4d4; --card: #232526; --border: #3a3a3a;
    --muted: #999;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg); color: var(--fg);
    padding: 24px 16px; max-width: 1200px; margin: 0 auto;
}}
h1 {{ font-size: 1.5rem; margin-bottom: 4px; }}
h2 {{ font-size: 1.1rem; margin-top: 24px; margin-bottom: 12px; }}
.subtitle {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 24px; }}
.section {{
    background: var(--card); border: 1px solid var(--border); border-radius: 8px;
    padding: 24px; margin-bottom: 24px;
}}
table {{ border-collapse: collapse; width: 100%; font-size: 0.85rem; }}
th, td {{ border: 1px solid var(--border); padding: 6px 10px; text-align: left; }}
th {{ background: var(--bg); font-weight: 600; }}
.mono {{ font-family: monospace; font-size: 0.82rem; }}
</style>
</head>
<body>

<h1>Sensitive API Change Attribution</h1>
<p class="subtitle">
    {len(all_results)} projects &middot; {grand_total} attributed changes
    ({totals.get('totalAdditions', 0)} additions, {totals.get('totalRemovals', 0)} removals)
    &middot; generated {datetime.now().isoformat()[:16]}
</p>

<div class="section">
    <h2>Attribution Totals</h2>
    <table>
        <thead><tr><th>Root Cause</th><th>Count</th><th>%</th></tr></thead>
        <tbody>
            {total_rows}
            <tr style="font-weight:700"><td>Total</td>
                <td>{grand_total}</td><td>100%</td></tr>
        </tbody>
    </table>
</div>

<div class="section">
    <h2>Per Project</h2>
    <div style="overflow-x:auto">
    <table>
        <thead><tr>
            <th>Project</th>
            {''.join(f'<th>{c}</th>' for c in CAUSES)}
            <th>Total</th>
        </tr></thead>
        <tbody>{proj_rows}</tbody>
    </table>
    </div>
</div>

</body>
</html>"""

    out_path.write_text(html, encoding="utf-8")


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def main():
    parser = argparse.ArgumentParser(
        description="Attribute sensitive API changes across project history.")
    parser.add_argument("reports_dir", nargs="?", default=str(REPORTS_BASE),
                        help="Base directory with per-project report subdirs")
    parser.add_argument("--output", help="Output directory (default: reports_dir)")
    parser.add_argument("--history-base",
                        help="Base directory containing per-commit Theo result data")
    args = parser.parse_args()

    base = Path(args.reports_dir)
    if not base.exists():
        print(f"Not found: {base}", file=sys.stderr)
        sys.exit(1)

    out_dir = Path(args.output) if args.output else base
    out_dir.mkdir(parents=True, exist_ok=True)

    all_results = []
    for proj_dir in sorted(base.iterdir()):
        if not proj_dir.is_dir():
            continue
        print(f"Analyzing {proj_dir.name}...")
        history_dir = (Path(args.history_base) / proj_dir.name
                       if args.history_base else None)
        result = analyze_project(proj_dir, history_dir)
        if result:
            all_results.append(result)

            # Write per-project JSON
            proj_out = out_dir / proj_dir.name
            proj_out.mkdir(parents=True, exist_ok=True)
            json_path = proj_out / "attribution_results.json"
            with open(json_path, "w") as f:
                json.dump(result, f, indent=2)
            print(f"  → {json_path}")

    if not all_results:
        print("No projects with attribution data found.")
        sys.exit(0)

    # Aggregate JSON
    aggregate = {
        "generated": datetime.now().isoformat(),
        "projectCount": len(all_results),
        "projects": [r["project"] for r in all_results],
        "totals": {},
    }
    for cause in CAUSES:
        aggregate["totals"][cause] = sum(
            r["summary"].get(cause, 0) for r in all_results)
    aggregate["totals"]["totalAdditions"] = sum(
        r["summary"].get("totalAdditions", 0) for r in all_results)
    aggregate["totals"]["totalRemovals"] = sum(
        r["summary"].get("totalRemovals", 0) for r in all_results)

    agg_path = out_dir / "attribution_aggregate.json"
    with open(agg_path, "w") as f:
        json.dump(aggregate, f, indent=2)
    print(f"\nAggregate JSON: {agg_path}")

    # HTML report
    html_path = out_dir / "attribution_summary.html"
    generate_html(all_results, html_path)
    print(f"HTML: {html_path}")

    # Print summary
    grand = sum(aggregate["totals"].get(c, 0) for c in CAUSES)
    print(f"\n{len(all_results)} projects, {grand} total attributed changes:")
    for cause in CAUSES:
        count = aggregate["totals"].get(cause, 0)
        pct = round(count / grand * 100, 1) if grand else 0
        print(f"  {cause:30s}: {count:5d} ({pct}%)")


if __name__ == "__main__":
    main()
