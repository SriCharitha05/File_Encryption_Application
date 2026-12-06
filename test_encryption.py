import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from main import (
    EncryptionError,
    decrypt_bytes,
    encrypt_bytes,
    encrypt_file,
    decrypt_file,
)


class EncryptionTests(unittest.TestCase):
    def test_round_trip(self):
        original = b"File encryption test data\x00\x01"
        encrypted = encrypt_bytes(original, "correct horse battery")
        self.assertNotEqual(encrypted, original)
        self.assertEqual(decrypt_bytes(encrypted, "correct horse battery"), original)

    def test_wrong_password_is_rejected(self):
        encrypted = encrypt_bytes(b"secret", "correct horse battery")
        with self.assertRaises(EncryptionError):
            decrypt_bytes(encrypted, "incorrect password")

    def test_modified_token_is_rejected(self):
        encrypted = bytearray(encrypt_bytes(b"secret", "correct horse battery"))
        encrypted[-1] ^= 1
        with self.assertRaises(EncryptionError):
            decrypt_bytes(bytes(encrypted), "correct horse battery")

    def test_short_password_is_rejected(self):
        with self.assertRaises(ValueError):
            encrypt_bytes(b"data", "short")

    def test_file_round_trip(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "sample.txt"
            encrypted = Path(folder) / "sample.txt.encrypted"
            recovered = Path(folder) / "recovered.txt"
            source.write_bytes(b"hello from a file")
            encrypt_file(str(source), str(encrypted), "correct horse battery")
            decrypt_file(str(encrypted), str(recovered), "correct horse battery")
            self.assertEqual(source.read_bytes(), recovered.read_bytes())

    def test_no_overwrite(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "sample.txt"
            output = Path(folder) / "output.encrypted"
            source.write_bytes(b"sample")
            output.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                encrypt_file(str(source), str(output), "correct horse battery")
            self.assertEqual(output.read_bytes(), b"existing")


if __name__ == "__main__":
    unittest.main()
