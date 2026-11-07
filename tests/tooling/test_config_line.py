import ast
import base64
import binascii
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from tools import config_line as codec
from config_vpn_vectors import make_fixtures, render_header


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = json.loads((ROOT / "tests/fixtures/config-line.json").read_text(encoding="ascii"))


def wrap(raw, text):
    return "awg1:" + base64.urlsafe_b64encode(
        raw + struct.pack(">I", binascii.crc32(text) & 0xffffffff)).rstrip(b"=").decode("ascii")


def compress(text, level=9, strategy=zlib.Z_DEFAULT_STRATEGY):
    obj = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy, zdict=codec.DICT)
    return obj.compress(text) + obj.flush()


class ConfigLineTests(unittest.TestCase):
    def rejects(self, value, reason):
        with self.assertRaises(codec.ConfigLineError) as raised:
            codec.decode(value)
        self.assertEqual(str(raised.exception), reason)
        self.assertEqual(raised.exception.reason, reason)

    def test_dictionary_is_exactly_the_public_c_dictionary(self):
        self.assertTrue(FIXTURE["public_synthetic"])
        self.assertEqual(codec.DICT.hex(), FIXTURE["dictionary_hex"])
        self.assertLessEqual(len(codec.DICT), 32768)

    def test_encoding_matches_versioned_golden_lines(self):
        for record in FIXTURE["records"]:
            if record["source"] != "tools/config_line.py encode":
                continue
            with self.subTest(name=record["name"]):
                self.assertEqual(codec.encode(record["text"].encode("ascii")), record["line"])

    def test_all_golden_lines_roundtrip(self):
        for record in FIXTURE["records"]:
            with self.subTest(name=record["name"]):
                self.assertEqual(codec.decode(record["line"]), record["text"].encode("ascii"))

    def test_c_golden_header_matches_fixture_byte_for_byte(self):
        header = (ROOT / "tests/config_line_fixtures.h").read_text(encoding="ascii")
        for record in FIXTURE["records"]:
            symbol = record["name"].replace("-", "_")
            for field in ("text", "line"):
                pattern = (r"static const char nc_config_line_" + symbol + "_" + field +
                           r"\[\] =\s*((?:\s*\"(?:[^\"\\]|\\.)*\")+)\s*;")
                match = re.search(pattern, header)
                self.assertIsNotNone(match)
                actual = "".join(ast.literal_eval(piece) for piece in re.findall(
                    r'"(?:[^"\\]|\\.)*"', match.group(1)))
                self.assertEqual(actual, record[field])

    def test_golden_block_variants_use_stored_fixed_and_dynamic(self):
        seen = set()
        for record in FIXTURE["records"]:
            if "block_type" not in record:
                continue
            encoded = record["line"][5:]
            payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            block_type = (payload[0] >> 1) & 3
            self.assertEqual(block_type, record["block_type"])
            seen.add(block_type)
        self.assertEqual(seen, {0, 1, 2})

    def test_large_i1_keeps_original_parser_line_and_total_limits(self):
        record = next(r for r in FIXTURE["records"] if r["name"] == "large_i1")
        self.assertEqual(len(record["text"]), codec.TEXT_MAX)
        self.assertEqual(max(map(len, record["text"].splitlines())), 4096)
        self.assertEqual(len(next(line for line in record["text"].splitlines()
                                  if line.startswith("I1="))), 4096)

    def test_empty_config_bytes_can_be_encoded_without_bypassing_client_parser(self):
        self.assertEqual(codec.decode(codec.encode(b"")), b"")

    def test_crc_uses_ieee_big_endian(self):
        line = codec.encode(b"123456789")[5:]
        payload = base64.urlsafe_b64decode(line + "=" * (-len(line) % 4))
        self.assertEqual(payload[-4:], bytes.fromhex("cbf43926"))

    def test_encode_rejects_non_ascii_before_compression(self):
        with self.assertRaisesRegex(codec.ConfigLineError, "^ascii$"):
            codec.encode(b"public\xff")

    def test_encode_rejects_config_over_limit(self):
        with self.assertRaisesRegex(codec.ConfigLineError, "^output_limit$"):
            codec.encode(b"a" * (codec.TEXT_MAX + 1))

    def test_empty_prefix_alphabet_padding_and_base64_tail_fail_distinctly(self):
        for line, reason in (("", "empty"), ("awg2:AA", "prefix"),
                             ("awg1:AA!", "base64_character"),
                             ("awg1:AA=", "base64_padding"),
                             ("awg1:A", "base64_length"),
                             ("awg1:AB", "base64_tail"),
                             ("awg1:AAB", "base64_tail"),
                             ("awg1:", "truncated"),
                             ("awg1:АА", "base64_character")):
            with self.subTest(reason=reason):
                self.rejects(line, reason)

    def test_line_over_limit_is_not_truncated(self):
        self.rejects(b"awg1:" + b"A" * codec.LINE_MAX, "line_limit")

    def test_decode_accepts_only_one_optional_final_lf_or_crlf(self):
        line = FIXTURE["records"][0]["line"]
        expected = FIXTURE["records"][0]["text"].encode("ascii")
        self.assertEqual(codec.decode(line + "\n"), expected)
        self.assertEqual(codec.decode(line + "\r\n"), expected)
        self.rejects(line + "\n\n", "base64_character")
        self.rejects(line + "\r", "base64_character")
        self.rejects(line + " ", "base64_character")

    def test_truncation_at_each_character_fails_without_echoing_input(self):
        line = FIXTURE["records"][0]["line"]
        for end in range(len(line)):
            with self.subTest(end=end), self.assertRaises(codec.ConfigLineError) as raised:
                codec.decode(line[:end])
            self.assertNotIn(line, str(raised.exception))

    def test_crc_mismatch_has_symbolic_reason(self):
        text = b"public synthetic text"
        self.rejects(wrap(compress(text), b"wrong CRC"), "crc")

    def test_truncated_deflate_is_rejected(self):
        text = b"public synthetic text" * 30
        self.rejects(wrap(compress(text)[:-1], text), "truncated")

    def test_trailing_bytes_before_crc_are_rejected(self):
        text = b"public synthetic text"
        self.rejects(wrap(compress(text) + b"junk", text), "trailing_data")

    def test_reserved_block_type_is_rejected(self):
        self.rejects(wrap(b"\x07", b""), "deflate")

    def test_zlib_wrapper_is_not_accepted_as_raw_deflate(self):
        text = b"public text"
        self.rejects(wrap(zlib.compress(text), text), "deflate")

    def test_bomb_is_stopped_at_output_limit(self):
        text = b"a" * (codec.TEXT_MAX + 1)
        self.rejects(wrap(compress(text), text), "output_limit")

    def test_ascii_boundary_roundtrips(self):
        rng = random.Random(0x029)
        text = bytes(rng.randrange(128) for _ in range(codec.TEXT_MAX))
        self.assertEqual(codec.decode(codec.encode(text)), text)

    def test_cli_pipe_roundtrip_and_no_config_in_arguments(self):
        text = FIXTURE["records"][0]["text"].encode("ascii")
        command = [sys.executable, "-B", str(ROOT / "tools/config_line.py")]
        encoded = subprocess.run(command + ["encode"], input=text, capture_output=True, check=True)
        self.assertEqual(encoded.stderr, b"")
        self.assertTrue(encoded.stdout.endswith(b"\n"))
        decoded = subprocess.run(command + ["decode"], input=encoded.stdout,
                                 capture_output=True, check=True)
        self.assertEqual(decoded.stdout, text)
        self.assertEqual(decoded.stderr, b"")

    def test_cli_errors_only_print_fixed_fields_and_reasons(self):
        command = [sys.executable, "-B", str(ROOT / "tools/config_line.py")]
        for args, data in ((["decode"], b"private-synthetic-marker"),
                           (["encode"], b"private-synthetic-marker\xff"),
                           (["unknown-private-synthetic-marker"], b"")):
            with self.subTest(args=args):
                result = subprocess.run(command + args, input=data, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"private-synthetic-marker", result.stderr)
                self.assertRegex(result.stderr.decode("ascii"),
                                 r"^error field=config_line line=0 code=4 reason=[a-z_]+\n$")

    def test_cli_oversize_input_fails_without_partial_output(self):
        command = [sys.executable, "-B", str(ROOT / "tools/config_line.py")]
        for action, value, reason in (("encode", b"a" * (codec.TEXT_MAX + 1), "output_limit"),
                                      ("decode", b"awg1:" + b"A" * codec.LINE_MAX, "line_limit")):
            with self.subTest(action=action):
                result = subprocess.run(command + [action], input=value, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(("reason=" + reason).encode("ascii"), result.stderr)

    def test_cli_missing_or_corrupt_public_dictionary_has_symbolic_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tools").mkdir()
            script = root / "tools/config_line.py"
            script.write_bytes((ROOT / "tools/config_line.py").read_bytes())
            for corrupt in (False, True):
                if corrupt:
                    (root / "src").mkdir()
                    (root / "src/config_line.c").write_text("public invalid dictionary", encoding="ascii")
                with self.subTest(corrupt=corrupt):
                    result = subprocess.run([sys.executable, "-B", str(script), "encode"],
                                            input=b"private-synthetic-marker", capture_output=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, b"")
                    self.assertEqual(result.stderr,
                                     b"error field=config_line line=0 code=4 reason=dictionary\n")


class VpnFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "tests/fixtures/config-vpn.json").read_text(encoding="ascii"))

    def test_public_synthetic_vectors_are_reproducible_from_python_json_zlib(self):
        self.assertTrue(self.fixture["public_synthetic"])
        self.assertEqual(self.fixture, make_fixtures())
        self.assertGreaterEqual(len(self.fixture["records"]), 30)
        self.assertGreaterEqual(len(self.fixture["failures"]), 60)

    def test_c_header_matches_python_vectors_byte_for_byte(self):
        self.assertEqual((ROOT / "tests/config_vpn_fixtures.h").read_text(encoding="utf-8"),
                         render_header(self.fixture))

    def test_all_golden_links_independently_extract_expected_config(self):
        for record in self.fixture["records"]:
            with self.subTest(name=record["name"]):
                encoded = record["line"][6:]
                raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                if raw.lstrip(b" \t\r\n").startswith(b"{"):
                    data = raw
                else:
                    declared, = struct.unpack(">I", raw[:4])
                    data = zlib.decompress(raw[4:])
                    self.assertEqual(len(data), declared)
                self.assertLessEqual(len(data), 262144)
                doc = json.loads(data)
                candidates = [entry for entry in doc["containers"]
                              if "awg" in entry or "wireguard" in entry]
                chosen = next((entry for entry in candidates
                               if entry["container"] == doc.get("defaultContainer")), None)
                if chosen is None:
                    chosen = next((entry for entry in candidates if "awg" in entry), candidates[0])
                protocol = chosen.get("awg", chosen.get("wireguard"))
                text = json.loads(protocol["last_config"])["config"]
                self.assertEqual(text.encode("utf-8"), record["text"].encode("utf-8"))
                self.assertLessEqual(len(text.encode("utf-8")), codec.TEXT_MAX)

    def test_optional_base64_padding_and_every_tail_length_have_vectors(self):
        for tail in range(3):
            for kind in ("zlib", "raw"):
                for padding in ("padded", "bare"):
                    name = f"tail_{tail}_{kind}_{padding}"
                    record = next(record for record in self.fixture["records"] if record["name"] == name)
                    encoded = record["line"][6:]
                    raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                    self.assertEqual(len(raw) % 3, tail)
                    if padding == "bare":
                        self.assertNotIn("=", encoded)
                    else:
                        self.assertEqual(len(encoded) % 4, 0)

    def test_escaping_unicode_and_dns_placeholders_are_real_vectors(self):
        records = {record["name"]: record for record in self.fixture["records"]}
        self.assertIn('"quote" \\ slash / and tab\t', records["config_escaping"]["text"])
        self.assertIn("Юникод ☃ 😀", records["unicode_escapes_and_surrogate_pair"]["text"])
        for name in ("dns_placeholders", "dns_placeholders_whitespace"):
            self.assertIn("$PRIMARY_DNS", records[name]["text"])
            self.assertIn("$SECONDARY_DNS", records[name]["text"])
        raw = records["unicode_raw_utf8"]["line"][6:]
        self.assertIn("Юникод".encode("utf-8"), base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))

    def test_distinct_failure_reasons_and_limits_are_represented(self):
        reasons = {record["reason"] for record in self.fixture["failures"]}
        self.assertTrue({"zlib_header", "adler", "length", "output_limit", "json", "json_depth",
                         "json_duplicate", "last_config", "config_missing", "no_awg_container",
                         "server_access", "config_placeholder"}.issubset(reasons))
        records = {record["name"]: record for record in self.fixture["failures"]}
        for name in ("declared_bomb", "actual_bomb", "config_over_limit"):
            self.assertEqual(records[name]["status"], "NC_LIMIT")
        for record in self.fixture["records"] + self.fixture["failures"]:
            self.assertLessEqual(len(record["line"]), codec.LINE_MAX)

    def test_compressed_vectors_use_qcompress_length_and_standard_zlib_without_dictionary(self):
        for record in self.fixture["records"]:
            encoded = record["line"][6:]
            raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            if raw.lstrip().startswith(b"{"):
                continue
            with self.subTest(name=record["name"]):
                cmf, flags = raw[4:6]
                self.assertEqual(cmf & 15, 8)
                self.assertEqual((cmf * 256 + flags) % 31, 0)
                self.assertFalse(flags & 32)
                inflater = zlib.decompressobj()
                data = inflater.decompress(raw[4:], 262145)
                self.assertTrue(inflater.eof)
                self.assertFalse(inflater.unused_data or inflater.unconsumed_tail)
                self.assertEqual(struct.pack(">I", len(data)), raw[:4])


if __name__ == "__main__":
    unittest.main()
