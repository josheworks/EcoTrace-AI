import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from examples.dx_local_tracking import record_example


class LocalTrackingTest(unittest.TestCase):
    def test_example_records_event(self):
        with TemporaryDirectory() as folder:
            event, events = record_example(Path(folder) / "test.db")

            self.assertTrue(event.request_id)
            self.assertEqual(len(events), 1)
            recorded = events[0]
            self.assertEqual(recorded.request_id, event.request_id)
            self.assertEqual(recorded.provider, "generic")
            self.assertEqual(recorded.model, "demo-model")
            self.assertEqual(recorded.latency_ms, 120)


if __name__ == "__main__":
    unittest.main()
