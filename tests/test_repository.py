from __future__ import annotations

import unittest
from pathlib import Path

from scripts.validate_repository import validate_repository

ROOT = Path(__file__).resolve().parents[1]


class RepositoryValidationTests(unittest.TestCase):
    def test_real_telemetry_portfolio_repository_is_internally_consistent(self) -> None:
        self.assertEqual([], validate_repository(ROOT))


if __name__ == "__main__":
    unittest.main()
