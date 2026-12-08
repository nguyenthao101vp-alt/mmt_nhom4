import unittest
from types import SimpleNamespace

from TV5_EdgeAI_Pipeline.main import require_tv6_digest_api


class TV6ContractCompatibilityTests(unittest.TestCase):
    def test_accepts_data_vault_with_digest_methods(self):
        client = SimpleNamespace(chain=SimpleNamespace(vault=SimpleNamespace(abi=[
            {"type": "function", "name": "addDigests"},
            {"type": "function", "name": "getDigests"},
        ])))

        require_tv6_digest_api(client)

    def test_rejects_data_vault_missing_digest_methods(self):
        client = SimpleNamespace(chain=SimpleNamespace(vault=SimpleNamespace(abi=[
            {"type": "function", "name": "addEncCids"},
        ])))

        with self.assertRaisesRegex(RuntimeError, "addDigests, getDigests"):
            require_tv6_digest_api(client)


if __name__ == "__main__":
    unittest.main()
