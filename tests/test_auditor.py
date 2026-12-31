import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from uninstall_collision_auditor import (  # noqa: E402
    audit,
    build_report,
    parse_assignments_text,
    parse_bloatware_text,
    render_markdown,
    render_text,
    verdict_for,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

COPILOT_COLLISION_CSV = """app_name,store_id,intent,group
Microsoft 365 Copilot,9WZDNCRD29V9,Required,All Devices
Microsoft 365 (Office),9WZDNCRD29V9,Required Uninstall,All Devices
"""


class TestParsing(unittest.TestCase):
    def test_csv_headers_and_intent_normalization(self):
        rows = parse_assignments_text(COPILOT_COLLISION_CSV)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].intent, "required")
        self.assertEqual(rows[1].intent, "uninstall")
        self.assertEqual(rows[0].group, "All Devices")

    def test_json_list_and_wrapped_forms(self):
        plain = json.dumps([{"name": "App A", "id": "pkg.a",
                             "assignment_intent": "Available",
                             "target": "Pilot"}])
        wrapped = json.dumps({"assignments": json.loads(plain)})
        for text in (plain, wrapped):
            rows = parse_assignments_text(text)
            self.assertEqual(rows[0].app_name, "App A")
            self.assertEqual(rows[0].intent, "available")

    def test_bloatware_txt_ignores_comments(self):
        entries = parse_bloatware_text(
            (EXAMPLES / "bloatware-sample.txt").read_text())
        self.assertIn("Microsoft.MicrosoftOfficeHub", entries)
        self.assertEqual(len(entries), 4)


class TestDetection(unittest.TestCase):
    def test_same_store_id_install_uninstall_is_no_go(self):
        findings = audit(parse_assignments_text(COPILOT_COLLISION_CSV))
        self.assertEqual(verdict_for(findings), "NO-GO")
        self.assertTrue(any(f.code == "same-id-install-uninstall"
                            and f.severity == "critical" for f in findings))

    def test_alias_family_collision_across_ids(self):
        rows = parse_assignments_text(
            (EXAMPLES / "assignments-sample.json").read_text())
        findings = audit(rows)
        self.assertEqual(verdict_for(findings), "NO-GO")
        self.assertTrue(any(f.code == "alias-family-collision"
                            for f in findings))

    def test_alias_uninstall_alone_is_review(self):
        rows = parse_assignments_text(
            "app_name,store_id,intent,group\n"
            "Microsoft 365 (Office),9WZDNCRD29V9,Uninstall,All Devices\n")
        findings = audit(rows)
        self.assertEqual(verdict_for(findings), "REVIEW")
        self.assertEqual(findings[0].code, "alias-uninstall-no-install")

    def test_disjoint_groups_downgrade_to_warning(self):
        rows = parse_assignments_text(
            "app_name,store_id,intent,group\n"
            "Widget,pkg.widget,Required,Sales Devices\n"
            "Widget,pkg.widget,Uninstall,Retired Devices\n")
        findings = audit(rows)
        self.assertEqual(verdict_for(findings), "REVIEW")
        self.assertTrue(all(f.severity == "warning" for f in findings))

    def test_bloatware_matching_required_app_is_critical(self):
        rows = parse_assignments_text(
            (EXAMPLES / "assignments-clean.csv").read_text())
        bloat = parse_bloatware_text(
            (EXAMPLES / "bloatware-sample.txt").read_text())
        findings = audit(rows, bloat)
        self.assertEqual(verdict_for(findings), "NO-GO")
        self.assertTrue(any(f.code == "bloatware-matches-assigned-app"
                            and f.severity == "critical" for f in findings))

    def test_duplicate_assignment_is_warning(self):
        rows = parse_assignments_text(
            "app_name,store_id,intent,group\n"
            "Widget,pkg.widget,Required,Pilot\n"
            "Widget,pkg.widget,Required,Pilot\n")
        findings = audit(rows)
        self.assertEqual(verdict_for(findings), "REVIEW")
        self.assertTrue(any(f.code == "duplicate-assignment"
                            for f in findings))

    def test_unknown_intent_flagged_not_crashed(self):
        rows = parse_assignments_text(
            "app_name,store_id,intent,group\n"
            "Widget,pkg.widget,Whenever,Pilot\n")
        findings = audit(rows)
        self.assertTrue(any(f.code == "unknown-intent" for f in findings))

    def test_clean_export_is_go(self):
        rows = parse_assignments_text(
            (EXAMPLES / "assignments-clean.csv").read_text())
        findings = audit(rows)
        self.assertEqual(findings, [])
        self.assertEqual(verdict_for(findings), "GO")


class TestReporting(unittest.TestCase):
    def test_report_and_renderers(self):
        rows = parse_assignments_text(COPILOT_COLLISION_CSV)
        report = build_report(rows, audit(rows), "sample.csv")
        self.assertEqual(report["verdict"], "NO-GO")
        self.assertTrue(report["offline"])
        self.assertFalse(report["live_tenant_tested"])
        self.assertIn("VERDICT: NO-GO", render_text(report))
        md = render_markdown(report)
        self.assertIn("# Intune Uninstall Collision Audit", md)
        self.assertIn("**Fix:**", md)
        json.dumps(report)  # must be JSON-serializable


if __name__ == "__main__":
    unittest.main()
