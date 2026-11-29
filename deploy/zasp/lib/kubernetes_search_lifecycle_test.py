"""Check routine Helm renders against an installed dedicated search topology."""
import copy
from pathlib import Path
import subprocess
import sys
import unittest

from kubernetes_dedicated_search_plan_test import APP_SET, NAMESPACE, PRIVATE_MARKER, RELEASE, SEARCH_SET, render, stream


GUARD = Path(__file__).with_name("kubernetes_search_lifecycle.py")


class ApplicationUpgradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modes = {mode: render(mode) for mode in ("prepare", "dedicated", "embedded")}

    def guard(self, objects, mode, accepted):
        manifest = stream(objects).encode()
        result = subprocess.run([sys.executable, str(GUARD), "guard", RELEASE, NAMESPACE, mode],
                                input=manifest, capture_output=True, check=False)
        self.assertEqual(result.returncode == 0, accepted, result.stderr)
        self.assertNotIn(PRIVATE_MARKER.encode(), result.stderr)
        self.assertEqual(result.stdout, manifest if accepted else b"")

    def test_normal_upgrade_preserves_both_stages_and_rejects_embedded_chart(self):
        for mode in ("prepare", "dedicated"):
            self.guard(self.modes[mode], mode, True)
            self.guard(self.modes["embedded"], mode, False)
        self.guard(self.modes["prepare"], "dedicated", False)

    def test_reintroducing_search_removing_tls_or_sharing_the_application_claim_fails(self):
        for suspect in ("old process", "TLS relay", "claim", "plaintext port"):
            with self.subTest(suspect=suspect):
                candidate = copy.deepcopy(self.modes["dedicated"])
                pod = candidate[SEARCH_SET]["spec"]["template"]["spec"]
                if suspect == "old process":
                    candidate[APP_SET]["spec"]["template"]["spec"]["initContainers"].append({"name": "opensearch"})
                elif suspect == "TLS relay":
                    pod["containers"] = [container for container in pod["containers"] if container["name"] != "search-tls"]
                elif suspect == "claim":
                    candidate[SEARCH_SET]["spec"]["volumeClaimTemplates"] = []
                else:
                    candidate["Service", NAMESPACE, RELEASE + "-opensearch-client"]["spec"]["ports"].append({"port": 9200})
                self.guard(candidate, "dedicated", False)


if __name__ == "__main__":
    unittest.main()
