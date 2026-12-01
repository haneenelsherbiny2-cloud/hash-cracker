"""
tests/test_hash_identifier.py
------------------------------
اختبارات وحدة (Unit Tests) لملف core/hash_identifier.py

لتشغيل الاختبارات من جذر المشروع:
    python -m unittest discover -s tests -v
أو باستخدام pytest (إن وُجد):
    pytest tests/ -v
"""

import unittest
import sys
import os

# إضافة مسار المشروع حتى يتمكن من إيجاد مجلد core
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.hash_identifier import (
    validate_hash,
    identify_hash,
    get_supported_algorithms,
    resolve_algorithm_choice,
)


class TestGetSupportedAlgorithms(unittest.TestCase):
    def test_returns_expected_algorithms(self):
        algos = get_supported_algorithms()
        for expected in ["MD5", "NTLM", "SHA1", "SHA256", "SHA512"]:
            self.assertIn(expected, algos)


class TestValidateHash(unittest.TestCase):
    def test_empty_string_is_invalid(self):
        result = validate_hash("")
        self.assertFalse(result.is_valid)
        self.assertIn("فارغة", result.error)

    def test_whitespace_only_is_invalid(self):
        result = validate_hash("     ")
        self.assertFalse(result.is_valid)

    def test_non_string_input_is_invalid(self):
        result = validate_hash(12345)  # type: ignore
        self.assertFalse(result.is_valid)

    def test_non_hex_characters_are_invalid(self):
        result = validate_hash("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")  # 32 حرف لكن z ليست hex
        self.assertFalse(result.is_valid)

    def test_wrong_length_is_invalid(self):
        result = validate_hash("abc123")  # طول غير مطابق لأي خوارزمية
        self.assertFalse(result.is_valid)

    def test_valid_md5_length_hex(self):
        result = validate_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertTrue(result.is_valid)
        self.assertEqual(result.cleaned_value, "5f4dcc3b5aa765d61d8327deb882cf99")

    def test_strips_surrounding_whitespace(self):
        result = validate_hash("   5f4dcc3b5aa765d61d8327deb882cf99   ")
        self.assertTrue(result.is_valid)
        self.assertEqual(result.cleaned_value, "5f4dcc3b5aa765d61d8327deb882cf99")

    def test_uppercase_hex_is_valid(self):
        result = validate_hash("5F4DCC3B5AA765D61D8327DEB882CF99")
        self.assertTrue(result.is_valid)


class TestIdentifyHash(unittest.TestCase):
    def test_md5_length_returns_md5_and_ntlm_as_ambiguous(self):
        # هذا هو الشرط الأهم في المهمة: طول 32 -> MD5 و NTLM معًا
        result = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertTrue(result.is_valid)
        self.assertIn("MD5", result.possible_algorithms)
        self.assertIn("NTLM", result.possible_algorithms)
        self.assertTrue(result.is_ambiguous)

    def test_sha1_length_returns_only_sha1(self):
        result = identify_hash("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")  # 40 حرف
        self.assertTrue(result.is_valid)
        self.assertEqual(result.possible_algorithms, ["SHA1"])
        self.assertFalse(result.is_ambiguous)

    def test_sha256_length_returns_only_sha256(self):
        result = identify_hash("a" * 64)
        self.assertTrue(result.is_valid)
        self.assertEqual(result.possible_algorithms, ["SHA256"])

    def test_sha512_length_returns_only_sha512(self):
        result = identify_hash("a" * 128)
        self.assertTrue(result.is_valid)
        self.assertEqual(result.possible_algorithms, ["SHA512"])

    def test_empty_input_returns_clear_error(self):
        result = identify_hash("")
        self.assertFalse(result.is_valid)
        self.assertTrue(len(result.error) > 0)

    def test_unsupported_length_returns_clear_error(self):
        result = identify_hash("abcd1234")  # طول غير مدعوم
        self.assertFalse(result.is_valid)
        self.assertTrue(len(result.error) > 0)

    def test_invalid_characters_returns_clear_error(self):
        result = identify_hash("g" * 32)  # g ليست من رموز hex
        self.assertFalse(result.is_valid)


class TestResolveAlgorithmChoice(unittest.TestCase):
    def test_user_selects_valid_option_from_ambiguous_result(self):
        identification = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        result = resolve_algorithm_choice(identification, "NTLM")
        self.assertTrue(result.is_valid)
        self.assertEqual(result.cleaned_value, "NTLM")

    def test_user_selects_option_not_in_possible_list(self):
        identification = identify_hash("a" * 64)  # SHA256 فقط
        result = resolve_algorithm_choice(identification, "MD5")
        self.assertFalse(result.is_valid)

    def test_user_selects_unsupported_algorithm(self):
        identification = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        result = resolve_algorithm_choice(identification, "CRC32")
        self.assertFalse(result.is_valid)

    def test_choice_is_case_insensitive(self):
        identification = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        result = resolve_algorithm_choice(identification, "md5")
        self.assertTrue(result.is_valid)
        self.assertEqual(result.cleaned_value, "MD5")


if __name__ == "__main__":
    unittest.main(verbosity=2)
