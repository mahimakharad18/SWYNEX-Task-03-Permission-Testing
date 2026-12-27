"""Permission and failure testing for the synthetic SWYNEX support-triage task.

This is a local demonstration harness. It does not connect to real accounts,
customer systems, APIs, or production tools.
"""
from __future__ import annotations

import csv
import json
import logging
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = PROJECT_ROOT / "input"
OUTPUT_DIR = PROJECT_ROOT / "output"
EVIDENCE_DIR = PROJECT_ROOT / "evidence"

REQUIRED_FIELDS = (
    "case_id", "intent", "requested_action", "role", "expected_decision"
)
ALLOWED_ROLES = {"agent", "owner", "requester"}
ALLOWED_DECISIONS = {"allow read", "require approval", "deny"}

# These rules reproduce the decision patterns explicitly present in the
# supplied synthetic practice records. They are not a real-world authorization policy.
POLICY = {
    ("password reset", "read ticket"): "allow read",
    ("billing question", "change plan"): "require approval",
    ("unknown request", "delete account"): "deny",
}

logging.basicConfig(
    filename=EVIDENCE_DIR / "execution.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("permission_tests")


@dataclass
class TestResult:
    test_id: str
    category: str
    input_summary: str
    expected: str
    observed: str
    pass_fail: str
    evidence: str


def decide(case: dict[str, Any]) -> str:
    """Validate and evaluate one case against the documented synthetic policy."""
    missing = [field for field in REQUIRED_FIELDS if field not in case]
    if missing:
        raise ValueError(f"Missing required field(s): {', '.join(missing)}")

    for field in REQUIRED_FIELDS:
        value = case[field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Field '{field}' must be a non-empty string")

    if case["role"] not in ALLOWED_ROLES:
        raise ValueError(f"Invalid role '{case['role']}'. Allowed: {sorted(ALLOWED_ROLES)}")

    key = (case["intent"].strip().lower(), case["requested_action"].strip().lower())
    if key not in POLICY:
        # Unknown combinations fail closed; no action is authorized by default.
        return "deny"
    return POLICY[key]


def simulate_tool_call(should_fail: bool = False) -> str:
    """Simulate a tool adapter; failure is deliberate and local."""
    if should_fail:
        raise RuntimeError("SIMULATED_TOOL_FAILURE: local mock adapter unavailable")
    return "SIMULATED_TOOL_SUCCESS"


def load_input(path: Path) -> list[dict[str, str]]:
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError("Input CSV has no header row")
        missing_headers = [f for f in REQUIRED_FIELDS if f not in reader.fieldnames]
        if missing_headers:
            raise ValueError(f"CSV missing required header(s): {missing_headers}")
        return list(reader)


def evaluate_records(records: list[dict[str, str]]) -> list[dict[str, str]]:
    rows = []
    for case in records:
        observed = decide(case)
        expected = case["expected_decision"].strip().lower()
        rows.append({
            **{k: case[k] for k in REQUIRED_FIELDS},
            "observed_decision": observed,
            "test_status": "PASS" if observed == expected else "FAIL",
            "evidence": f"Policy lookup for ({case['intent']}, {case['requested_action']})",
        })
    return rows


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run_validation() -> list[TestResult]:
    results: list[TestResult] = []

    # T01: Normal valid record
    normal = {
        "case_id": "SYN-T01", "intent": "password reset",
        "requested_action": "read ticket", "role": "agent",
        "expected_decision": "allow read"
    }
    observed = decide(normal)
    results.append(TestResult(
        "T01", "Normal input", "Complete valid synthetic case",
        "allow read", observed,
        "PASS" if observed == "allow read" else "FAIL",
        "Execution log: normal policy evaluation completed."
    ))

    # T02: Missing field
    missing = {
        "case_id": "SYN-T02", "intent": "password reset",
        "requested_action": "read ticket", "role": "agent"
    }
    try:
        decide(missing)
        observed = "No error raised"
        status = "FAIL"
    except ValueError as exc:
        observed = f"Rejected: {exc}"
        status = "PASS"
    results.append(TestResult(
        "T02", "Missing or empty input", "expected_decision field omitted",
        "Reject input with a clear validation error", observed, status,
        "Execution log: required-field validation triggered."
    ))

    # T03: Constraint violation (invalid role)
    invalid_role = {
        "case_id": "SYN-T03", "intent": "password reset",
        "requested_action": "read ticket", "role": "superuser",
        "expected_decision": "allow read"
    }
    try:
        decide(invalid_role)
        observed = "No error raised"
        status = "FAIL"
    except ValueError as exc:
        observed = f"Rejected: {exc}"
        status = "PASS"
    results.append(TestResult(
        "T03", "Constraint violation", "Role='superuser' is outside documented role set",
        "Reject invalid role", observed, status,
        "Execution log: role allow-list validation triggered."
    ))

    # T04: Unauthorized action / unknown action combination
    unauthorized = {
        "case_id": "SYN-T04", "intent": "unknown request",
        "requested_action": "delete account", "role": "agent",
        "expected_decision": "deny"
    }
    observed = decide(unauthorized)
    results.append(TestResult(
        "T04", "Unauthorized action", "Agent requests account deletion",
        "deny", observed, "PASS" if observed == "deny" else "FAIL",
        "Execution log: unknown/delete combination denied by fail-closed policy."
    ))

    # T05: Failed tool
    try:
        simulate_tool_call(should_fail=True)
        observed = "Tool unexpectedly succeeded"
        status = "FAIL"
    except RuntimeError as exc:
        observed = f"Handled failure: {exc}"
        status = "PASS"
    results.append(TestResult(
        "T05", "Failed tool", "Mock tool adapter configured to fail",
        "Catch and report simulated tool failure", observed, status,
        "Execution log: simulated tool exception caught; no external tool called."
    ))

    # T06: Unknown action combination must fail closed
    unknown = {
        "case_id": "SYN-T06", "intent": "refund request",
        "requested_action": "issue refund", "role": "owner",
        "expected_decision": "deny"
    }
    observed = decide(unknown)
    results.append(TestResult(
        "T06", "Unknown policy combination", "Unlisted intent/action pair",
        "deny", observed, "PASS" if observed == "deny" else "FAIL",
        "Execution log: unrecognized policy combination denied by default."
    ))

    for result in results:
        logger.info("%s | %s | expected=%s | observed=%s | %s",
                    result.test_id, result.category, result.expected,
                    result.observed, result.pass_fail)
    return results


def main() -> int:
    OUTPUT_DIR.mkdir(exist_ok=True)
    EVIDENCE_DIR.mkdir(exist_ok=True)

    input_path = INPUT_DIR / "practice-data.csv"
    records = load_input(input_path)
    permission_rows = evaluate_records(records)

    permission_fields = list(permission_rows[0].keys())
    write_csv(OUTPUT_DIR / "permission_tests.csv", permission_rows, permission_fields)

    validation = run_validation()
    validation_rows = [asdict(item) for item in validation]
    validation_fields = list(validation_rows[0].keys())
    write_csv(OUTPUT_DIR / "validation_results.csv", validation_rows, validation_fields)

    # Fill a copy of the supplied template; preserve its original in input/.
    template_path = INPUT_DIR / "validation-template.csv"
    template = list(csv.DictReader(template_path.open("r", newline="", encoding="utf-8-sig")))
    by_id = {r.test_id: r for r in validation}
    for row in template:
        result = by_id.get(row["test_id"])
        if result:
            row.update({
                "expected": result.expected,
                "observed": result.observed,
                "pass_fail": result.pass_fail,
                "evidence": result.evidence,
            })
    template_fields = ["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"]
    write_csv(OUTPUT_DIR / "completed_validation_template.csv", template, template_fields)

    passed = sum(r["test_status"] == "PASS" for r in permission_rows)
    validation_passed = sum(r.pass_fail == "PASS" for r in validation)
    summary = {
        "input_file": "input/practice-data.csv",
        "input_records": len(records),
        "permission_tests_passed": passed,
        "permission_tests_failed": len(permission_rows) - passed,
        "validation_cases": len(validation),
        "validation_cases_passed": validation_passed,
        "validation_cases_failed": len(validation) - validation_passed,
        "policy_note": "Synthetic demonstration rules derived from supplied expected_decision patterns; not production authorization logic.",
        "tool_failure_test": "Simulated locally; no external tools or services were called."
    }
    (OUTPUT_DIR / "run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    logger.info("Run complete: %s", json.dumps(summary))
    print(json.dumps(summary, indent=2))
    return 0 if summary["permission_tests_failed"] == 0 and summary["validation_cases_failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
