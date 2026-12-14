#!/usr/bin/env python

"""Tests for `multihash` package."""

from binascii import hexlify

import pytest

import multihash.base58 as base58
from multihash import (
    coerce_code,
    decode,
    encode,
    from_b58_string,
    from_hex_string,
    get_prefix,
    is_app_code,
    is_valid,
    is_valid_code,
    to_b58_string,
    to_hex_string,
)
from multihash.constants import HASH_TABLE

VALID_TABLE = (
    {
        "encoding": {
            "code": 0x11,
            "name": "sha1",
        },
        "hex": "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33",
        "length": 20,
    },
    {
        "encoding": {
            "code": 0x11,
            "name": "sha1",
        },
        "hex": "0beec7b8",
        "length": 4,
    },
    {
        "encoding": {
            "code": 0x12,
            "name": "sha2-256",
        },
        "hex": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
        "length": 32,
    },
    {
        "encoding": {
            "code": 0x12,
            "name": "sha2-256",
        },
        "hex": "2c26b46b",
        "length": 4,
    },
)

INVALID_TABLE = (
    {"code": 0x00, "length": 32, "hex": "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33"},
    {"code": 0x11, "length": 21, "hex": "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33"},
    {"code": 0x11, "length": 20, "hex": "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a"},
    {"code": 0x11, "length": 20, "hex": "f0"},
    {"code": 0x31, "length": 20, "hex": "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33"},
    {"code": 0x12, "length": 32, "hex": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7"},
    {"code": 0xB205, "length": 5, "hex": "2c26b0"},
    {
        "code": 0xB23F,
        "length": 0x3F,
        "hex": (
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e72c26b46b6f8ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e"
        ),
    },
)

INVALID_BYTE_TYPES = ("a", 1, 1.0, [], {})
INVALID_STRING_TYPES = (b"a", 1, 1.0, [], {})


def make_hash(code, size, hex_):
    return (
        code.to_bytes((code.bit_length() + 7) // 8, byteorder="big")
        + size.to_bytes((size.bit_length() + 7) // 8, byteorder="big")
        + bytes.fromhex(hex_)
    )


class ToHexStringTestCase:
    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_to_hex_string_valid(self, value):
        """to_hex_string: test if it passes for all valid cases"""
        code = value["encoding"]["code"]
        buffer = encode(bytes.fromhex(value["hex"]), code)
        assert to_hex_string(buffer) == hexlify(buffer).decode()

    @pytest.mark.parametrize("value", INVALID_BYTE_TYPES)
    def test_to_hex_string_invalid_type(self, value):
        """to_hex_string: raises TypeError for invalid types"""
        with pytest.raises(TypeError) as excinfo:
            to_hex_string(value)
        assert "multihash should be bytes" in str(excinfo.value)


class FromHexStringTestCase:
    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_from_digest_string_valid(self, value):
        """from_hex_string: decodes the correct values"""
        code = value["encoding"]["code"]
        buffer = encode(bytes.fromhex(value["hex"]), code)
        assert from_hex_string(hexlify(buffer).decode()) == buffer

    @pytest.mark.parametrize("value", INVALID_STRING_TYPES)
    def test_from_hex_string_invalid_type(self, value):
        """from_hex_string: raises TypeError for invalid types"""
        with pytest.raises(TypeError) as excinfo:
            from_hex_string(value)
        assert "multihash should be str" in str(excinfo.value)


class To58StringTestCase:
    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_to_b58_string_valid(self, value):
        """to_b58_string: test if it passes for all valid cases"""
        code = value["encoding"]["code"]
        buffer = encode(bytes.fromhex(value["hex"]), code)
        assert to_b58_string(buffer) == base58.b58encode(buffer).decode()

    @pytest.mark.parametrize("value", INVALID_BYTE_TYPES)
    def test_to_b58_string_invalid(self, value):
        """to_b58_string: raises TypeError for invalid types"""
        with pytest.raises(TypeError) as excinfo:
            to_b58_string(value)
        assert "multihash should be bytes" in str(excinfo.value)


class FromB58StringTestCase:
    def test_from_b58_string_valid(self):
        """from_b58_string: test if it passes for all valid cases"""
        expected = "QmPfjpVaf593UQJ9a5ECvdh2x17XuJYG5Yanv5UFnH3jPE"
        actual = bytes.fromhex("122013bf801597d74a660453412635edd8c34271e5998f801fac5d700c6ce8d8e461")
        assert from_b58_string(expected) == actual

    @pytest.mark.parametrize("value", INVALID_STRING_TYPES)
    def test_from_b58_string_invalid(self, value):
        """from_b58_string: raises TypeError for invalid types"""
        with pytest.raises(TypeError) as excinfo:
            from_b58_string(value)
        assert "multihash should be str" in str(excinfo.value)


class IsAppCodeTestCase:
    @pytest.mark.parametrize("value", (0x01, 0x0F, 0x04))
    def test_is_app_code_valid(self, value):
        """is_app_code: returns True for all valid cases"""
        assert is_app_code(value)

    @pytest.mark.parametrize("value", (0x00, 0x11, 0x10, 0xFFFF))
    def test_is_app_code_invalid(self, value):
        """is_app_code: returns False for invalid cases"""
        assert not is_app_code(value)


class CoerceCodeTestCase:
    @pytest.mark.parametrize("value", HASH_TABLE[:15] + HASH_TABLE[:15])
    def test_coerce_code_valid(self, value):
        """coerce_code: returns code for all valid cases"""
        assert coerce_code(value["hash"]) == value["code"]
        assert coerce_code(value["code"]) == value["code"]

    @pytest.mark.parametrize("value", ("SHa1", "SHA256", 0xF0F0FF0))
    def test_coerce_code_invalid(self, value):
        """coerce_code: raises ValueError for invalid cases"""
        with pytest.raises(ValueError) as excinfo:
            coerce_code(value)
        assert "Unsupported hash" in str(excinfo.value)

    @pytest.mark.parametrize("value", (1.0, [], {}))
    def test_coerce_code_invalid_type(self, value):
        """coerce_code: raises TypeError for invalid cases"""
        with pytest.raises(TypeError) as excinfo:
            coerce_code(value)
        assert "should be either an integer or a string" in str(excinfo.value)


class IsValidCodeTestCase:
    @pytest.mark.parametrize("value", (0x02, 0x0F, 0x13))
    def test_is_valid_code_valid(self, value):
        """is_valid_code: returns True for all valid cases"""
        assert is_valid_code(value)

    @pytest.mark.parametrize("value", (0x0FF, 0x10, 0x90))
    def test_is_valid_code_invalid(self, value):
        """is_valid_code: returns False for all invalid cases"""
        assert not is_valid_code(value)


class DecodeTestCase:
    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_decode_valid(self, value):
        """decode: works for all valid cases"""
        code = value["encoding"]["code"]
        buffer = make_hash(code, value["length"], value["hex"])
        name = value["encoding"]["name"]
        actual = bytes.fromhex(value["hex"])

        r = decode(buffer)
        expected = r.digest

        assert r.code == code
        assert r.name == name
        assert r.length == len(actual)
        assert actual == expected

    def test_decode_app_code(self):
        """decode: works for all app codes"""
        code = 0x08
        hex_ = "fdfdfdfdfd"
        buffer = make_hash(code, 5, hex_)
        actual = bytes.fromhex(hex_)

        r = decode(buffer)
        expected = r.digest

        assert r.code == code
        assert r.length == len(actual)
        assert actual == expected

    @pytest.mark.parametrize("value", INVALID_BYTE_TYPES)
    def test_decode_incorrect_types(self, value):
        """decode: raises TypeError if the type is incorrect"""
        with pytest.raises(TypeError) as excinfo:
            decode(value)
        assert "should be bytes" in str(excinfo.value)

    def test_decode_type_error_message_interpolates_type(self):
        """decode: TypeError message must include the actual type, not a literal {}

        Regression test for issue #47: the previous code used
        ``TypeError("multihash should be bytes, not {}", type(multihash))`` without
        an ``f`` prefix, so the ``{}`` placeholder was rendered literally and the
        user saw ``"multihash should be bytes, not {}"`` instead of the offending
        type.
        """
        with pytest.raises(TypeError) as excinfo:
            decode("not bytes")
        message = str(excinfo.value)
        assert "should be bytes, not" in message
        assert "{}" not in message
        assert "<class 'str'>" in message

        with pytest.raises(TypeError) as excinfo:
            decode(["a", "b"])
        assert "{}" not in str(excinfo.value)
        assert "<class 'list'>" in str(excinfo.value)

    @pytest.mark.parametrize("value", (b"", b"a"))
    def test_decode_less_length(self, value):
        """decode: raises ValueError if the length is less than 2"""
        with pytest.raises(ValueError) as excinfo:
            decode(value)
        assert "at least 2 bytes" in str(excinfo.value)

    @pytest.mark.parametrize("name, code", (("identity", 0x00), ("sha2-256", 0x12)))
    def test_decode_empty_digest(self, name, code):
        """decode: a multihash with a zero-length digest is two bytes"""
        mh = decode(bytes([code, 0]))
        assert (mh.code, mh.name, mh.length, mh.digest) == (code, name, 0, b"")

    def test_empty_identity_roundtrip(self):
        """encode/decode: the empty identity multihash (as in CID bafkqaaa) round-trips"""
        encoded = encode(b"", "identity")
        assert encoded == b"\x00\x00"
        assert decode(encoded).encode() == encoded
        assert is_valid(encoded)

    def test_decode_invalid_code(self):
        """decode: raises ValueError if the code is invalid"""
        value = make_hash(0xFFF0, 10, "ffffffff")
        with pytest.raises(ValueError) as excinfo:
            decode(value)
        assert "Unsupported hash code" in str(excinfo.value)

    def test_decode_invalid_length(self):
        """decode: raises ValueError if the length is invalid"""
        value = make_hash(0x13, 0, "ffffffff")
        with pytest.raises(ValueError) as excinfo:
            decode(value)
        assert "Invalid length" in str(excinfo.value)

    def test_decode_unequal_length(self):
        """decode: raises ValueError if the length is not same"""
        value = make_hash(0x13, 40, "ffffffff")
        with pytest.raises(ValueError) as excinfo:
            decode(value)
        assert "Inconsistent multihash length" in str(excinfo.value)

    def test_decode_invalid_varint(self):
        """decode: raises ValueError if invalid varint is provided"""
        value = b"\xff\xff\xff"
        with pytest.raises(ValueError) as excinfo:
            decode(value)
        assert "Invalid varint provided" in str(excinfo.value)


class EncodeTestCase:
    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_encode_valid(self, value):
        """encode: encodes stuff for all valid cases"""
        code = value["encoding"]["code"]
        actual = make_hash(code, value["length"], value["hex"])
        name = value["encoding"]["name"]
        assert hexlify(encode(bytes.fromhex(value["hex"]), code, value["length"])) == hexlify(actual)
        assert hexlify(encode(bytes.fromhex(value["hex"]), name, value["length"])) == hexlify(actual)

    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_encode_no_length(self, value):
        """encode: encodes stuff for all valid cases when length is not given"""
        code = value["encoding"]["code"]
        actual = make_hash(code, value["length"], value["hex"])
        name = value["encoding"]["name"]
        assert hexlify(encode(bytes.fromhex(value["hex"]), code)) == hexlify(actual)
        assert hexlify(encode(bytes.fromhex(value["hex"]), name)) == hexlify(actual)

    def test_encode_unequal_length(self):
        """encode: raises ValueError when unequal lengths are given"""
        value = VALID_TABLE[-1]
        code = value["encoding"]["code"]

        with pytest.raises(ValueError) as excinfo:
            assert encode(bytes.fromhex(value["hex"]), code, value["length"] + 1)
        assert "digest length should be equal" in str(excinfo.value)

    @pytest.mark.parametrize("value", INVALID_BYTE_TYPES)
    def test_encode_invalid_type(self, value):
        """encode: raises TypeError when invalid type is given"""
        with pytest.raises(TypeError) as excinfo:
            encode(value, 0x11)
        assert "must be a bytes object" in str(excinfo.value)


class IsValidTestCase:
    @pytest.mark.parametrize("value", VALID_TABLE)
    def test_is_valid_valid(self, value):
        """is_valid: returns True for all valid cases"""
        assert is_valid(make_hash(value["encoding"]["code"], value["length"], value["hex"]))

    @pytest.mark.parametrize("value", INVALID_TABLE)
    def test_is_valid_invalid(self, value):
        """is_valid: returns False for all invalid cases"""
        assert not is_valid(make_hash(value["code"], value["length"], value["hex"]))


class GetPrefixTestCase:
    def test_get_prefix_valid(self):
        """get_prefix: returns valid prefix"""
        multihash = encode(b"foo", 0x11, 3)
        prefix = get_prefix(multihash)
        assert hexlify(prefix).decode() == "1103"

    def test_get_prefix_invalid(self):
        """get_prefix: raises ValueError for invalid cases"""
        with pytest.raises(ValueError):
            get_prefix(b"foobar")

    def test_get_prefix_multi_byte_code(self):
        """get_prefix: correctly parses multi-byte varints"""
        from multihash.funcs import Func
        from multihash.multihash import sum as mh_sum

        # sha2_224 code is 0x1013, which takes 2 bytes for the varint.
        # Length 28 takes 1 byte. Total prefix = 3 bytes.
        mh = mh_sum(b"test", Func.sha2_224)
        prefix = get_prefix(mh.encode())
        assert prefix == mh.encode()[:3]

    def test_get_prefix_three_byte_code(self):
        """get_prefix: correctly parses 3-byte code varints (blake2b-256)"""
        from multihash.funcs import Func
        from multihash.multihash import sum as mh_sum

        # blake2b-256 code is 0xB220 (3-byte varint); length 32 is 1 byte.
        mh = mh_sum(b"test", Func.blake2b_256)
        encoded = mh.encode()
        prefix = get_prefix(encoded)
        assert prefix == encoded[:4]
        assert len(prefix) == 4

    def test_get_prefix_type_error(self):
        """get_prefix: raises TypeError when not passed bytes"""
        with pytest.raises(TypeError, match="multihash should be bytes"):
            get_prefix("not bytes")
