import unittest
import tempfile
from pathlib import Path

from dictionary_engine import (
    load_wordlist,
    calculate_hash,
    dictionary_attack
)


class TestDictionaryEngine(unittest.TestCase):

    def test_md5(self):
        result = calculate_hash("password", "md5")
        self.assertEqual(
            result,
            "5f4dcc3b5aa765d61d8327deb882cf99"
        )

    def test_sha1(self):
        result = calculate_hash("password", "sha1")
        self.assertEqual(len(result), 40)

    def test_sha256(self):
        result = calculate_hash("password", "sha256")
        self.assertEqual(len(result), 64)

    def test_sha512(self):
        result = calculate_hash("password", "sha512")
        self.assertEqual(len(result), 128)

    def test_ntlm(self):
        result = calculate_hash("password", "ntlm")
        self.assertEqual(
            result,
            "8846f7eaee8fb117ad06bdd830b7586c"
        )

    def test_password_found(self):
        words = ["admin", "hello123", "welcome"]
        target = calculate_hash("hello123", "md5")

        result = dictionary_attack(target, "md5", words)

        self.assertEqual(result["status"], "Success")
        self.assertEqual(result["recovered_value"], "hello123")
        self.assertEqual(result["attempts"], 2)

    def test_password_not_found(self):
        words = ["admin", "welcome"]
        target = calculate_hash("unknown", "md5")

        result = dictionary_attack(target, "md5", words)

        self.assertEqual(result["status"], "Not Found")
        self.assertIsNone(result["recovered_value"])

    def test_empty_wordlist(self):
        target = calculate_hash("password", "md5")

        result = dictionary_attack(target, "md5", [])

        self.assertEqual(result["status"], "Not Found")
        self.assertEqual(result["attempts"], 0)

    def test_load_wordlist(self):
        with tempfile.TemporaryDirectory() as temp_dir:

            file_path = Path(temp_dir) / "test.txt"
            file_path.write_text(
                "admin\npassword\nhello123\n",
                encoding="utf-8"
            )

            words = list(load_wordlist(file_path))

            self.assertEqual(
                words,
                ["admin", "password", "hello123"]
            )

    def test_invalid_algorithm(self):
        with self.assertRaises(ValueError):
            calculate_hash("password", "invalid")

    def test_invalid_batch_size(self):
        target = calculate_hash("password", "md5")

        with self.assertRaises(ValueError):
            dictionary_attack(
                target,
                "md5",
                ["password"],
                batch_size=0
            )

    def test_empty_target_hash(self):
        with self.assertRaises(ValueError):
            dictionary_attack(
                "",
                "md5",
                ["password"]
            )

    def test_empty_algorithm(self):
        with self.assertRaises(ValueError):
            dictionary_attack(
                "5f4dcc3b5aa765d61d8327deb882cf99",
                "",
                ["password"]
            )


if __name__ == "__main__":
    unittest.main()