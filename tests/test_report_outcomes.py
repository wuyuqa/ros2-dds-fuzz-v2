"""Display-only report accounting; fixtures grant no execution or candidate credit."""
import json

from r2f.reports.run_report import audit_report


def test_report_keeps_primary_pass_separate_from_final_deferred(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"campaign_kind": "reporting_fixture", "rows": [
        {"actual_run": True, "oracle_verdict": "pass", "triage_disposition": "pass",
         "reason_code": "oracle_pass"},
        {"actual_run": True, "oracle_verdict": "pass", "triage_disposition": "deferred",
         "reason_code": "effect_evidence_incomplete"},
        {"actual_run": False, "oracle_verdict": "not_applicable", "triage_disposition": "rejected",
         "reason_code": "no_effective_input"},
    ]}))
    result = audit_report(path)
    assert result["sealed"] is False
    assert result["outcome_summary"] == {
        "scope": "reported_rows", "actual_run_rows": 2, "nonactual_rows": 1,
        "primary_oracle_counts": {"pass": 2}, "final_triage_counts": {"pass": 1, "deferred": 1},
        "actual_reason_counts": {"oracle_pass": 1, "effect_evidence_incomplete": 1},
        "nonactual_reason_counts": {"no_effective_input": 1},
    }


def test_legacy_row_without_final_triage_is_reported_as_unreported(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"campaign_kind": "reporting_fixture", "rows": [
        {"actual_run": True, "oracle_verdict": "pass", "reason_code": "oracle_pass"},
    ], "outcome_summary": {"final_triage_counts": {"pass": 1}}}))
    original = path.read_bytes()
    result = audit_report(path)
    assert result["outcome_summary"]["primary_oracle_counts"] == {"pass": 1}
    assert result["outcome_summary"]["final_triage_counts"] == {"unreported": 1}
    assert result["sealed"] is False
    assert path.read_bytes() == original
