"""Automated tests for SecureCheck's analyzer (Stage 4).

Only fictional/safe test passwords are used here. Never put a real
password in a test, example, or screenshot.

Run from the securecheck folder with:
    python -m unittest discover -s tests -v
"""

import os
import sys
import unittest

# Make sure Python can find analyzer.py in the project root folder,
# no matter which folder the tests are run from.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer import (
    analyze_password,
    character_pool_size,
    classify_strength,
    contains_weak_pattern,
    entropy,
    get_suggestions,
    has_digit,
    has_lowercase,
    has_special_character,
    has_uppercase,
    password_length,
)


class TestBasicChecks(unittest.TestCase):
    def test_password_length(self):
        self.assertEqual(password_length("FakePass123"), 11)
        self.assertEqual(password_length(""), 0)
        self.assertEqual(password_length("ab"), 2)

    def test_has_uppercase(self):
        self.assertTrue(has_uppercase("FakePass123"))
        self.assertFalse(has_uppercase("fakepass123"))
        self.assertFalse(has_uppercase(""))

    def test_has_lowercase(self):
        self.assertTrue(has_lowercase("FakePass123"))
        self.assertFalse(has_lowercase("FAKEPASS123"))
        self.assertFalse(has_lowercase(""))

    def test_has_digit(self):
        self.assertTrue(has_digit("FakePass123"))
        self.assertFalse(has_digit("FakePassword"))
        self.assertFalse(has_digit(""))

    def test_has_special_character(self):
        self.assertTrue(has_special_character("FakePass123!"))
        self.assertFalse(has_special_character("FakePass123"))
        self.assertFalse(has_special_character(""))


class TestWeakPatterns(unittest.TestCase):
    def test_exact_weak_pattern(self):
        self.assertTrue(contains_weak_pattern("password"))

    def test_weak_pattern_as_substring(self):
        self.assertTrue(contains_weak_pattern("my123456xyz"))

    def test_weak_pattern_case_insensitive(self):
        self.assertTrue(contains_weak_pattern("Password"))
        self.assertTrue(contains_weak_pattern("PASSWORD"))

    def test_no_weak_pattern(self):
        self.assertFalse(contains_weak_pattern("FakePass123!"))
        self.assertFalse(contains_weak_pattern(""))


class TestSuggestions(unittest.TestCase):
    def test_short_password_gets_length_suggestion(self):
        suggestions = get_suggestions("abc")
        self.assertTrue(any("longer" in s for s in suggestions))

    def test_missing_types_get_suggestions(self):
        suggestions = get_suggestions("abcdefghijkl")
        self.assertTrue(any("uppercase" in s for s in suggestions))
        self.assertTrue(any("numbers" in s for s in suggestions))
        self.assertTrue(any("special" in s for s in suggestions))

    def test_weak_pattern_gets_suggestion(self):
        suggestions = get_suggestions("Password123!")
        self.assertTrue(any("common" in s for s in suggestions))

    def test_strong_password_gets_positive_message(self):
        suggestions = get_suggestions("FakePass123!")
        self.assertEqual(len(suggestions), 1)
        self.assertIn("Looks good", suggestions[0])


class TestEntropy(unittest.TestCase):
    def test_empty_password_entropy_is_zero(self):
        self.assertEqual(entropy(""), 0.0)

    def test_character_pool_sizes(self):
        self.assertEqual(character_pool_size("abc"), 26)
        self.assertEqual(character_pool_size("ABC"), 26)
        self.assertEqual(character_pool_size("123"), 10)
        self.assertEqual(character_pool_size("!@#"), 32)
        self.assertEqual(character_pool_size("FakePass123!"), 94)

    def test_longer_password_has_more_entropy(self):
        self.assertGreater(entropy("FakePass123!"), entropy("Fake1!"))

    def test_more_character_types_have_more_entropy(self):
        self.assertGreater(entropy("FakePass123!"), entropy("fakepassfake"))


class TestClassification(unittest.TestCase):
    def test_empty_password_is_weak(self):
        self.assertEqual(classify_strength(""), "Weak")

    def test_very_short_password_is_weak(self):
        self.assertEqual(classify_strength("Ab1!"), "Weak")

    def test_only_lowercase_is_weak(self):
        self.assertEqual(classify_strength("abcdefgh"), "Weak")

    def test_weak_pattern_is_weak(self):
        self.assertEqual(classify_strength("Password123!"), "Weak")

    def test_medium_password(self):
        self.assertEqual(classify_strength("FakePass123"), "Medium")

    def test_strong_password(self):
        self.assertEqual(classify_strength("FakePass123!"), "Strong")


class TestAnalyzePassword(unittest.TestCase):
    def test_returns_classification_entropy_and_suggestions(self):
        classification, entropy_bits, suggestions = analyze_password("FakePass123!")
        self.assertEqual(classification, "Strong")
        self.assertGreater(entropy_bits, 0)
        self.assertIsInstance(suggestions, list)


if __name__ == "__main__":
    unittest.main()
