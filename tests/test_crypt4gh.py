import unittest
from oarepo_c4gh.crypt4gh.crypt4gh import Crypt4GH
from oarepo_c4gh.key.c4gh import C4GHKey
from _test_data import (
    alice_pub_bstr,
    alice_sec_bstr,
    alice_sec_password,
    hello_world_encrypted,
    hello_world_bob_encrypted,
    hello_world_corrupted,
    hello_alice_range,
    hello_alice_range_twice,
    hello_unknown_packet,
    hello_unknown_method,
    hello_different_multi_range,
    bob_sec_bstr,
    bob_sec_password,
)
import io
import sys
from oarepo_c4gh.exceptions import (
    Crypt4GHHeaderException,
    Crypt4GHProcessedException,
    Crypt4GHHeaderException,
    Crypt4GHHeaderPacketException,
    Crypt4GHDEKException,
    Crypt4GHKeyException,
)
from oarepo_c4gh.crypt4gh.dek import DEK
from oarepo_c4gh.key.key_collection import KeyCollection
from oarepo_c4gh.key.external_software import ExternalSoftwareKey


def _create_crypt4gh_with_bad_key():
    akey = C4GHKey.from_bytes(alice_pub_bstr)
    crypt4gh = Crypt4GH(io.BytesIO(b""), akey)


def _test_hello_world_data_blocks(blocks):
    for block in blocks:
        assert len(block.ciphertext) == 41, "Incorrect ciphertext block length"
        assert block.is_deciphered, "Not decrypted"
        assert block.cleartext == b"Hello World!\n", "Incorrectly decrypted"
        assert block.offset == 0, "Invalid first block offset"


def _test_incorrect_magic_exception(akey):
    crypt4gh = Crypt4GH(io.BytesIO(b"NotC4GH!"), akey, False)
    assert crypt4gh.header is not None


_short_packet_bytes = b"crypt4gh\x01\x00\x00\x00\x01\x00\x00\x00\x10\x00\x00\x00"


def _test_short_packet_exception(akey):
    crypt4gh = Crypt4GH(
        io.BytesIO(_short_packet_bytes),
        akey,
        False,
    )
    assert crypt4gh.header.packets is not None


class TestCrypt4GH(unittest.TestCase):
    def test_init_bad_key(self):
        self.assertRaises(Crypt4GHHeaderException, _create_crypt4gh_with_bad_key)

    def test_init_bad_key_exception(self):
        try:
            _create_crypt4gh_with_bad_key
        except Crypt4GHKeyException as ex:
            assert ex.code == "KEY", "Incorrect exception code"

    def test_init_good_key(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(
            io.BytesIO(b"crypt4gh\x01\x00\x00\x00\x00\x00\x00\x00"), akey
        )

    def test_encrypted_hello_header(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, analyze=True)
        header = crypt4gh.header
        packets = header.packets
        assert len(packets) == 1, f"Invalid number of header packets - {len(packets)}"
        dek_packet = packets[0]
        assert dek_packet.is_readable, "Cannot decrypt header packet"
        assert dek_packet.is_data_encryption_parameters, "Invalid packet type"
        assert dek_packet.packet_data is not None, "Packet data is not kept"
        assert (
            dek_packet.data_encryption_key is not None
        ), "Dit not get Data Encryption Key"
        assert (
            not dek_packet.is_edit_list
        ), "Incorrect predicate result (both Edit List and Data Encryption Parameters)"
        assert not header.deks.empty, "No DEKs found"
        assert dek_packet.reader_key is not None, "No reader key for DEK packet"
        assert header.deks[0].key == akey.public_key, "DEK not unlocked by used key"
        assert header.reader_keys_used == [
            akey.public_key
        ], "Alice's key not collected as successfull reader"
        assert dek_packet.packet_type == 0, "DEK packet must have packet_type 0"
        assert dek_packet.content is not None, "DEK packet must have readable content"
        assert dek_packet.length > 0, "Non-positive length of DEK packet"

    def test_encrypted_hello_blocks(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, analyze=True)
        _test_hello_world_data_blocks(crypt4gh.data_blocks)

    def test_encrypted_hello_blocks_as_clear(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, analyze=True)
        _test_hello_world_data_blocks(crypt4gh.clear_blocks)

    def test_encrypted_blocks_restart(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey)
        _test_hello_world_data_blocks(crypt4gh.data_blocks)
        self.assertRaises(
            Crypt4GHProcessedException,
            lambda: _test_hello_world_data_blocks(crypt4gh.data_blocks),
        )

    def test_no_decryption(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(
            io.BytesIO(hello_world_encrypted), akey, False, analyze=True
        )
        num_blocks = 0
        for block in crypt4gh.data_blocks:
            num_blocks = num_blocks + 1
            assert len(block.ciphertext) == 41, "Incorrect ciphertext block length"
        assert num_blocks == 1, "Did not read block without decrypting"

    def test_deks_availability(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, False)
        assert not crypt4gh.header.deks.empty, "No DEKs read"

    def test_incorrect_magic(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        self.assertRaises(
            Crypt4GHHeaderException,
            lambda: _test_incorrect_magic_exception(akey),
        )

    def test_correct_magic_and_version(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, False)
        assert (
            crypt4gh.header.magic_bytes == b"crypt4gh"
        ), "Incorrect magic bytes returned"
        assert crypt4gh.header.version == 1, "Incorrect version returned"

    def test_short_packet(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        self.assertRaises(
            Crypt4GHHeaderPacketException,
            lambda: _test_short_packet_exception(akey),
        )

    def test_wrongly_encrypted_packet(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        with self.assertRaisesRegex(
            Crypt4GHHeaderPacketException, "supported encryption"
        ):
            crypt4gh = Crypt4GH(
                io.BytesIO(
                    b"crypt4gh\x01\x00\x00\x00\x01\x00\x00\x00"
                    b"\x48\x00\x00\x00\x01\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                ),
                akey,
                False,
            )
            assert crypt4gh.header.packets is not None

    def test_short_exception_code(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        try:
            crypt4gh = Crypt4GH(io.BytesIO(_short_packet_bytes), akey)
            assert crypt4gh.header.packets is not None
        except Crypt4GHHeaderPacketException as ex:
            assert ex.code == "HEADERPACKET", "Incorrect exception code"

    def test_invalid_signature(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        self.assertRaises(
            Crypt4GHHeaderException,
            lambda: Crypt4GH(io.BytesIO(b"crypt4gh\x00\x00\x00\x02"), akey),
        )

    def test_missing_private_key(self):
        akey = C4GHKey.from_bytes(alice_pub_bstr)
        self.assertRaises(
            Crypt4GHKeyException,
            lambda: Crypt4GH(io.BytesIO(hello_world_encrypted), akey),
        )

    def test_wrong_private_key(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_bob_encrypted), akey, analyze=True)
        assert crypt4gh.header.deks.empty, "Some DEKs from nowhere"
        self.assertRaises(
            Crypt4GHHeaderPacketException,
            lambda: crypt4gh.header.packets[0].data_encryption_key,
        )

    def test_dek_length_check(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, False)
        self.assertRaises(
            Crypt4GHDEKException,
            lambda: crypt4gh.header.deks.contains_dek(DEK(b"abcd", None)),
        )

    def test_corrupted_block(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_corrupted), akey)
        for block in crypt4gh.data_blocks:
            assert not block.is_deciphered, "Readable corrupted block"

    def test_edit_list_packet(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_alice_range), akey)
        for block in crypt4gh.data_blocks:
            assert block.is_deciphered
        assert crypt4gh.header.edit_list == [2, 1], "Incorrect edit list read"

    def test_multi_edit_list_packet(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_alice_range_twice), akey)
        self.assertRaises(AssertionError, lambda: crypt4gh.header.packets)

    def test_multi_bad_edit_list_packet(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        bkey = C4GHKey.from_bytes(bob_sec_bstr, lambda: bob_sec_password)
        keyset = KeyCollection(akey, bkey)
        crypt4gh = Crypt4GH(io.BytesIO(hello_different_multi_range), keyset)
        self.assertRaises(AssertionError, lambda: crypt4gh.header.packets)

    def test_unknown_packet(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_unknown_packet), akey)
        for block in crypt4gh.data_blocks:
            assert block.is_deciphered

    def test_unknown_encryption_method(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_unknown_method), akey)

        def _process():
            for block in crypt4gh.data_blocks:
                pass

        self.assertRaises(Crypt4GHHeaderPacketException, _process)

    def test_short_block_decryption(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted[:136]), akey)
        count = 0
        for block in crypt4gh.data_blocks:
            count = count + 1
        assert count == 0, "Should not read any packet!"

    def test_analyzer_result(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, analyze=True)
        for block in crypt4gh.data_blocks:
            pass
        rdict = crypt4gh.analyzer.to_dict()
        assert len(rdict["header"]) == 1, "Incorrect number of packets"
        assert (
            rdict["header"][0]
            == b'\xa3!\x11\x9d`!\xcd^\x0c\x02\x1fW"M1\x0f\x80\xbe\x9c\xdav\xb6\x92\xd4\x89kP\xa1T\xbf\xc4\x1e'
        ), "Incorrect reader key for packet 0"
        assert len(rdict["readers"]) == 1, "Incorrect number of reader keys"
        assert (
            rdict["readers"][0]
            == b'\xa3!\x11\x9d`!\xcd^\x0c\x02\x1fW"M1\x0f\x80\xbe\x9c\xdav\xb6\x92\xd4\x89kP\xa1T\xbf\xc4\x1e'
        )
        assert len(rdict["blocks"]) == 1, "Incorrect number of data blocks"
        assert rdict["blocks"][0] == 0, "Incorrect DEK index"

    def test_passing_collection(self):
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        keyc = KeyCollection(akey)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), keyc, analyze=True)

    def test_packet_shorter_than_minimum(self):
        """A length below 68 is refused before anything else is read
        (a length below 4 used to read the rest of the stream)."""
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        data = hello_world_encrypted[:16] + (0).to_bytes(4, "little")
        istream = io.BytesIO(data + b"rest of the stream")
        crypt4gh = Crypt4GH(istream, akey)
        with self.assertRaisesRegex(Crypt4GHHeaderPacketException, "shorter"):
            crypt4gh.header.packets
        assert istream.tell() == len(data), "Read past the packet length"

    def test_max_packets(self):
        """Too many packets are refused before any packet is read."""
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        istream = io.BytesIO(hello_world_encrypted)
        with self.assertRaisesRegex(Crypt4GHHeaderException, "at most 0"):
            Crypt4GH(istream, akey, max_packets=0)
        assert istream.tell() == 16, "Read past the packet count"
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, max_packets=1)
        assert len(crypt4gh.header.packets) == 1

    def test_max_packet_length(self):
        """A longer packet is refused before it is read."""
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        length = int.from_bytes(hello_world_encrypted[16:20], "little")
        istream = io.BytesIO(hello_world_encrypted)
        crypt4gh = Crypt4GH(istream, akey, max_packet_length=length - 1)
        with self.assertRaisesRegex(Crypt4GHHeaderPacketException, "longer"):
            crypt4gh.header.packets
        assert istream.tell() == 20, "Read past the packet length"
        crypt4gh = Crypt4GH(
            io.BytesIO(hello_world_encrypted), akey, max_packet_length=length
        )
        assert crypt4gh.header.packets[0].length == length

    def test_packet_short_read(self):
        """Not enough bytes are available for given packet length."""
        akey = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        short_hello = hello_world_encrypted[0:31]
        with self.assertRaisesRegex(Crypt4GHHeaderPacketException, "read only"):
            crypt4gh = Crypt4GH(io.BytesIO(short_hello), akey)
            dummy = crypt4gh.header.packets


class TestExternalKey(unittest.TestCase):
    def test_external_software(self):
        # see above hello_header
        akey0 = C4GHKey.from_bytes(alice_sec_bstr, lambda: alice_sec_password)
        akey = ExternalSoftwareKey(akey0)
        crypt4gh = Crypt4GH(io.BytesIO(hello_world_encrypted), akey, analyze=True)
        header = crypt4gh.header
        packets = header.packets
        assert len(packets) == 1, f"Invalid number of header packets - {len(packets)}"
        dek_packet = packets[0]
        assert dek_packet.is_readable, "Cannot decrypt header packet"
        assert dek_packet.is_data_encryption_parameters, "Invalid packet type"
        assert dek_packet.packet_data is not None, "Packet data is not kept"
        assert (
            dek_packet.data_encryption_key is not None
        ), "Dit not get Data Encryption Key"
        assert (
            not dek_packet.is_edit_list
        ), "Incorrect predicate result (both Edit List and Data Encryption Parameters)"
        assert not header.deks.empty, "No DEKs found"
        assert dek_packet.reader_key is not None, "No reader key for DEK packet"
        assert header.deks[0].key == akey.public_key, "DEK not unlocked by used key"
        assert header.reader_keys_used == [
            akey.public_key
        ], "Alice's key not collected as successfull reader"
        assert dek_packet.packet_type == 0, "DEK packet must have packet_type 0"
        assert dek_packet.content is not None, "DEK packet must have readable content"
        assert dek_packet.length > 0, "Non-positive length of DEK packet"


if __name__ == "__main__":
    unittest.main()
