import hashlib
from pathlib import Path
import re
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[2]
COMMIT = "5e2b8f02682f39c6d304b09a657be4e16dfe4b22"
MANIFEST = "scripts/hosted-connector-nine.mjs"
HELPER = "services/platform/internal/testopenfga/credentials.go"


class HistoryScanConfig(unittest.TestCase):
    def test_manifest_exception_binds_all_four_fields_to_the_source_digest(self):
        config = tomllib.loads((ROOT / ".gitleaks.toml").read_text())
        self.assertEqual(set(config), {"extend", "allowlists"})
        self.assertEqual(config["extend"], {"useDefault": True})
        entry, = config["allowlists"]
        source_digest = hashlib.sha256((ROOT / HELPER).read_bytes()).hexdigest()
        manifest = (ROOT / MANIFEST).read_text(encoding="utf-8")
        self.assertIn(f'"{HELPER}": "{source_digest}"', manifest)
        self.assertEqual(entry["condition"], "AND")
        self.assertEqual(entry["commits"], [COMMIT])
        self.assertEqual(entry["targetRules"], ["generic-api-key"])
        self.assertEqual(entry["paths"], [r"^scripts/hosted-connector-nine\.mjs$"])
        self.assertEqual(entry["regexes"], [f"^{re.escape(source_digest)}$"])
        self.assertEqual(set(entry), {"description", "condition", "commits", "targetRules", "paths", "regexes"})


if __name__ == "__main__":
    unittest.main()
