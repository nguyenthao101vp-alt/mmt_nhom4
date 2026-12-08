import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

from TV5_EdgeAI_Pipeline.whitelist_manager import Whitelist


class WhitelistManagementTests(unittest.TestCase):
    def test_list_entries_prints_ids_and_names_without_embeddings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            whitelist = Whitelist(Path(temp_dir) / "known_faces.json")
            whitelist.entries = [{
                "person_id": "person-1",
                "display_name": "Test Person",
                "embedding": np.asarray([0.1, 0.2], dtype=np.float32),
            }]
            output = io.StringIO()

            with contextlib.redirect_stdout(output):
                whitelist.list_entries()

            self.assertIn("person-1", output.getvalue())
            self.assertIn("Test Person", output.getvalue())
            self.assertNotIn("0.1", output.getvalue())

    def test_remove_by_id_persists_remaining_entries(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "known_faces.json"
            whitelist = Whitelist(path)
            whitelist.entries = [
                {
                    "person_id": "person-1",
                    "display_name": "First",
                    "embedding": np.asarray([0.1, 0.2], dtype=np.float32),
                },
                {
                    "person_id": "person-2",
                    "display_name": "Second",
                    "embedding": np.asarray([0.3, 0.4], dtype=np.float32),
                },
            ]

            whitelist.remove_by_id("person-1")

            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual([entry["person_id"] for entry in stored], ["person-2"])

    def test_remove_by_unknown_id_reports_error_without_changing_entries(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            whitelist = Whitelist(Path(temp_dir) / "known_faces.json")
            whitelist.entries = [{
                "person_id": "person-1",
                "display_name": "First",
                "embedding": np.asarray([0.1, 0.2], dtype=np.float32),
            }]

            with self.assertRaisesRegex(ValueError, "person_id"):
                whitelist.remove_by_id("missing")

            self.assertEqual(len(whitelist.entries), 1)


if __name__ == "__main__":
    unittest.main()
