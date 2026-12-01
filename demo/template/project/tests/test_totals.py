import unittest
from decimal import Decimal

from src.totals import total


class TotalTest(unittest.TestCase):
    def test_two_lines(self):
        self.assertEqual(total([19.95, 19.95]), Decimal("43.13"))


if __name__ == "__main__":
    unittest.main()
