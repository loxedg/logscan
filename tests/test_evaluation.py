"""Offline checks for the scoring and alignment code. No dataset files are needed."""

import unittest
from unittest.mock import patch

import evaluate


class EvaluationTest(unittest.TestCase):
    def test_confusion_matrix(self):
        truth = {"one": True, "two": True, "three": False, "four": False, "five": True}
        self.assertEqual(evaluate.score("sample", truth, {"one", "three"}, 1),
                         ["sample", 5, 1, 1, 2, 1, "50.00", "33.33", "40.00", 1])
        self.assertEqual(evaluate.score("empty", {}, set())[6:9], ["n/a"] * 3)
        with self.assertRaises(ValueError):
            evaluate.counts(truth, {"unknown"})

    def test_alignment(self):
        with self.assertRaises(ValueError):
            evaluate.aligned([b"x"], [], "line")
        with self.assertRaises(ValueError):
            evaluate.aligned([b"x", b"y"], [{"line": "1"}, {"line": "1"}], "line")

    def test_source_and_row_units_are_separate(self):
        rows = [(b"192.0.2.1", b" a", "event"), (b"192.0.2.1", b" b", None),
                (b"192.0.2.2", b" c", None)]
        with patch.object(evaluate, "run", side_effect=[({"r0.invalid", "r1.invalid"}, 0),
                                                       ({"192.0.2.1"}, 0)]) as run:
            requests, sources = evaluate.web(None, "sample", rows, False)
            self.assertEqual(requests[1:6], [3, 1, 1, 0, 1])
            self.assertEqual(sources[1:6], [2, 1, 0, 0, 1])
            self.assertEqual(run.call_args_list[0][0][1], [b"r0.invalid a", b"r1.invalid b", b"r2.invalid c"])
            self.assertEqual(run.call_args_list[1][0][1], [b"192.0.2.1 a", b"192.0.2.1 b", b"192.0.2.2 c"])

    def test_ignored_record_still_counts(self):
        with patch.object(evaluate, "run", return_value=(set(), 1)):
            result = evaluate.request_scores(None, "sample", [(b" bad", "attack"), (b" ok", None)])
            self.assertEqual(result[1:9], [2, 0, 0, 1, 1, "n/a", "0.00", "0.00"])


if __name__ == "__main__":
    unittest.main()
