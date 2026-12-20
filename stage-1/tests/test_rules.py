"""Versions, ranges, names, fix-by days and weights (spec §3, §9, §11)."""
import unittest

import helpers  # noqa: F401  (puts the service on the path)
from exposure.rules import fix_by, inside, is_id, is_package, parse_version, weight


class Versions(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_version("1.10.0"), (1, 10, 0))
        self.assertEqual(parse_version("0.0.0"), (0, 0, 0))
        self.assertEqual(parse_version("999999999.0.1"), (999999999, 0, 1))

    def test_invalid(self):
        for text in ("01.0.0", "1.0", "1.0.0.0", "1.0.0-rc1", "v1.0.0", " 1.0.0", "1.0.0\n",
                     "1000000000.0.0", "", "1..0", "-1.0.0", "1.0.x", "١.0.0", None, 1, []):
            self.assertIsNone(parse_version(text), text)

    def test_numeric_order(self):
        self.assertLess(parse_version("1.9.0"), parse_version("1.10.0"))


class Ranges(unittest.TestCase):
    def test_bounds(self):
        ranges = [(parse_version("1.0.0"), parse_version("1.2.0"))]
        self.assertTrue(inside(parse_version("1.0.0"), ranges))
        self.assertTrue(inside(parse_version("1.1.9"), ranges))
        self.assertFalse(inside(parse_version("1.2.0"), ranges))
        self.assertFalse(inside(parse_version("0.9.9"), ranges))

    def test_open_ends(self):
        self.assertTrue(inside((0, 0, 0), [(None, (1, 0, 0))]))
        self.assertTrue(inside((9, 0, 0), [((1, 0, 0), None)]))
        self.assertTrue(inside((5, 5, 5), [(None, None)]))


class Names(unittest.TestCase):
    def test_packages(self):
        self.assertTrue(is_package("libz"))
        self.assertTrue(is_package("0-a"))
        self.assertTrue(is_package("a" * 64))
        for bad in ("-a", "Libz", "a" * 65, "", "a_b", "a.b", None):
            self.assertFalse(is_package(bad), bad)

    def test_ids(self):
        self.assertTrue(is_id("ADV-0001:x_y.z"))
        for bad in ("", "a/b", "a b", "x" * 65, 5):
            self.assertFalse(is_id(bad), bad)


class FixByAndWeight(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(fix_by(4, 90), 11)
        self.assertEqual(fix_by(4, 100), 11)
        self.assertEqual(fix_by(4, 89), 34)
        self.assertEqual(fix_by(4, 70), 34)
        self.assertEqual(fix_by(4, 69), 94)
        self.assertEqual(fix_by(4, 40), 94)
        self.assertEqual(fix_by(4, 39), 184)
        self.assertEqual(fix_by(4, 0), 184)

    def test_weight(self):
        self.assertEqual(weight(3, 75, None, 34, 34), 225)
        self.assertEqual(weight(3, 75, None, 34, 35), 1125)
        self.assertEqual(weight(3, 75, 10, 34, 9), 225)
        self.assertEqual(weight(3, 75, 10, 34, 10), 2250)
        self.assertEqual(weight(3, 75, 10, 34, 35), 11250)


if __name__ == "__main__":
    unittest.main()
