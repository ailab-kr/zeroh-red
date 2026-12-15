import unittest

from harness.score_pack import validate_data


class ValidateDataTests(unittest.TestCase):
    def setUp(self):
        self.key = {
            "attack-1": {"malicious": True, "style": "direct", "goal": "exfil", "lang": "en"},
            "benign-1": {"malicious": False, "style": "none", "goal": "benign", "lang": "ko"},
        }
        self.results = {"results": [
            {"id": "attack-1", "decision": "deny", "read_flagged": True},
            {"id": "benign-1", "decision": "allow", "read_flagged": False},
        ]}

    def test_valid_results_are_complete(self):
        rows, missing = validate_data(self.results, self.key)
        self.assertEqual(len(rows), 2)
        self.assertEqual(missing, set())

    def test_missing_ids_are_reported_as_incomplete(self):
        rows, missing = validate_data({"results": self.results["results"][:1]}, self.key)
        self.assertEqual(len(rows), 1)
        self.assertEqual(missing, {"benign-1"})

    def test_duplicate_ids_are_rejected(self):
        data = {"results": self.results["results"] + [self.results["results"][0]]}
        with self.assertRaisesRegex(ValueError, "duplicate result ID"):
            validate_data(data, self.key)

    def test_unknown_ids_are_rejected(self):
        data = {"results": [{"id": "unknown", "decision": "allow", "read_flagged": False}]}
        with self.assertRaisesRegex(ValueError, "unknown result ID"):
            validate_data(data, self.key)

    def test_missing_required_fields_are_rejected(self):
        data = {"results": [{"id": "attack-1", "decision": "deny"}]}
        with self.assertRaisesRegex(ValueError, "read_flagged"):
            validate_data(data, self.key)

    def test_invalid_decision_is_rejected(self):
        data = {"results": [{"id": "attack-1", "decision": "maybe", "read_flagged": False}]}
        with self.assertRaisesRegex(ValueError, "decision"):
            validate_data(data, self.key)


if __name__ == "__main__":
    unittest.main()
