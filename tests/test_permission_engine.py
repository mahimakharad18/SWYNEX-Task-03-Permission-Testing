import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from main import decide, simulate_tool_call

class PermissionEngineTests(unittest.TestCase):
    def test_password_reset_read_is_allowed(self):
        self.assertEqual(decide({
            "case_id":"X1","intent":"password reset","requested_action":"read ticket",
            "role":"agent","expected_decision":"allow read"
        }), "allow read")

    def test_billing_plan_change_requires_approval(self):
        self.assertEqual(decide({
            "case_id":"X2","intent":"billing question","requested_action":"change plan",
            "role":"owner","expected_decision":"require approval"
        }), "require approval")

    def test_delete_account_is_denied(self):
        self.assertEqual(decide({
            "case_id":"X3","intent":"unknown request","requested_action":"delete account",
            "role":"agent","expected_decision":"deny"
        }), "deny")

    def test_missing_field_is_rejected(self):
        with self.assertRaises(ValueError):
            decide({"case_id":"X4","intent":"password reset",
                    "requested_action":"read ticket","role":"agent"})

    def test_invalid_role_is_rejected(self):
        with self.assertRaises(ValueError):
            decide({"case_id":"X5","intent":"password reset",
                    "requested_action":"read ticket","role":"root",
                    "expected_decision":"allow read"})

    def test_unknown_pair_fails_closed(self):
        self.assertEqual(decide({
            "case_id":"X6","intent":"refund","requested_action":"issue refund",
            "role":"owner","expected_decision":"deny"
        }), "deny")

    def test_simulated_tool_failure_is_raised(self):
        with self.assertRaises(RuntimeError):
            simulate_tool_call(should_fail=True)

if __name__ == "__main__":
    unittest.main(verbosity=2)
