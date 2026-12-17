import unittest
from unittest.mock import patch
from pytest import mark

try:
    from oarepo_c4gh.key.yubikey import PIVYubiKey
    from ykman.device import list_all_devices
    yk_not_supported = False
except ModuleNotFoundError:
    yk_not_supported = True

import contextlib
import io
from oarepo_c4gh.exceptions import Crypt4GHKeyException


class MockPIVConn:

    def __init__(self, script):
        self._step = 0
        self.transport = "usb"
        self._script = script
        pass

    def __exit__(self, a, b, c):
        pass

    def __enter__(self):
        return self

    def send_and_receive(self, apdu):
        print(f"apdu >> {apdu}")
        self._step = self._step + 1
        print(self._step)
        if self._step == 1:
            return apdu, 0x9000
        elif self._step == 2:
            return b"\x05\x03\x00", 0x9000
        elif self._step == 3:
            return (
                b"\x02\x02\x01\x01"  # TAG_METADATA_POLICY [0] = PIN, [1] = touch
                b"\x05\x01\x01"  # TAG_METADATA_IS_DEFAULT
                b"\x01\x01\x08",  # TAG_METADATA_ALGO AES128
                0x9000,
            )
        elif self._step == 4:
            if self._script == 0:
                return (
                    b"\x02\x02\x01\x01"  # TAG_METADATA_POLICY [0] = PIN, [1] = touch
                    b"\x05\x01\x01"  # TAG_METADATA_IS_DEFAULT
                    b"\x01\x01\xe1"  # TAG_METADATA_ALGO X25519
                    b"\x03\x01\x01"  # TAG_METADATA_ORIGIN ORIGIN_GENERATED
                    b"\x04\x22\x86\x20"  # TAG_METADATA_PUBLIC_KEY, 0x22 total length, 0x20 wrapped length of 0x86
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                    0x9000,
                )
            else:  # 1
                return (
                    b"\x02\x02\x01\x01"  # TAG_METADATA_POLICY [0] = PIN, [1] = touch
                    b"\x05\x01\x01"  # TAG_METADATA_IS_DEFAULT
                    b"\x01\x01\xe0"  # TAG_METADATA_ALGO Ed25519
                    b"\x03\x01\x01"  # TAG_METADATA_ORIGIN ORIGIN_GENERATED
                    b"\x04\x22\x86\x20"  # TAG_METADATA_PUBLIC_KEY, 0x22 total length, 0x20 wrapped length of 0x86
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                    0x9000,
                )
        else:
            return b"\x7c\x03\x82\x01\x00", 0x9000


class MockPIVYubiKey:

    def __init__(self, script=0):
        # 0 - for public_key
        # 1 - public key failure
        # 2 - for ECDH
        self._script = script

    def open_connection(self, arg):
        return MockPIVConn(self._script)


class TestYubiKeyPIV(unittest.TestCase):

    @mark.skipif(yk_not_supported, reason="YubiKey libraries not installed")
    def test_construction(self):
        pivyk = PIVYubiKey("1234")

    @mark.skipif(yk_not_supported, reason="YubiKey libraries not installed")
    def test_public_key(self):
        with patch.object(
            PIVYubiKey, "_list_all_devices", return_value=[[MockPIVYubiKey(), 1]]
        ):
            pivyk = PIVYubiKey("1234")
            pk = pivyk.public_key

    @mark.skipif(yk_not_supported, reason="YubiKey libraries not installed")
    def test_real_list_all_devices(self):
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                pivyk = PIVYubiKey("1234")
                pk = pivyk.public_key
            except:
                pass

    @mark.skipif(yk_not_supported, reason="YubiKey libraries not installed")
    def test_public_key_failure(self):
        with self.assertRaisesRegex(Crypt4GHKeyException, "not contain"):
            with patch.object(
                PIVYubiKey, "_list_all_devices", return_value=[[MockPIVYubiKey(1), 1]]
            ):
                pivyk = PIVYubiKey("1234")
                pk = pivyk.public_key

    @mark.skipif(yk_not_supported, reason="YubiKey libraries not installed")
    def test_ecdh_point(self):
        with patch.object(
            PIVYubiKey, "_list_all_devices", return_value=[[MockPIVYubiKey(2), 1]]
        ):
            print("====")
            pivyk = PIVYubiKey("1234")
            pk = pivyk.compute_ecdh(
                b"\x09\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            )
            print("done")


if __name__ == "__main__":
    unittest.main()
