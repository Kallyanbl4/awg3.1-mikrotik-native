"""Reproducible public synthetic vpn:// vectors, using only Python json/zlib."""

import base64
import json
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parents[2]


def dumps(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def link(data, compressed=True, padding=False):
    if isinstance(data, str):
        data = data.encode("utf-8")
    payload = struct.pack(">I", len(data)) + zlib.compress(data) if compressed else data
    encoded = base64.urlsafe_b64encode(payload).decode("ascii")
    return "vpn://" + (encoded if padding else encoded.rstrip("="))


def container(text, name="amnezia-awg", protocol="awg", **extra):
    return {"container": name, protocol: {"last_config": dumps({"config": text, **extra})}}


def document(text, name="amnezia-awg", protocol="awg", **extra):
    return {"containers": [container(text, name, protocol)], "defaultContainer": name, **extra}


def make_fixtures():
    minimal = json.loads((ROOT / "tests/fixtures/config-line.json").read_text())["records"][0]["text"]
    records = []
    failures = []

    def good(name, doc, text=minimal, compressed=True, padding=False):
        data = dumps(doc) if not isinstance(doc, str) else doc
        records.append({"name": name, "line": link(data, compressed, padding), "text": text})

    def bad(name, data, reason="json", compressed=True, status="NC_INVALID", payload=None):
        encoded = ("vpn://" + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")) if payload is not None else link(data, compressed)
        failures.append({"name": name, "line": encoded, "reason": reason, "status": status})

    good("compressed_awg", document(minimal))
    good("raw_awg", document(minimal), compressed=False)
    good("compressed_wireguard", document(minimal, "amnezia-wireguard", "wireguard"))
    good("raw_wireguard", document(minimal, "amnezia-wireguard", "wireguard"), compressed=False)
    alternate = "# selected default container\n" + minimal
    doc = {"containers": [container(minimal), container(alternate, "preferred", "wireguard")], "defaultContainer": "preferred"}
    good("default_wireguard_beats_first_awg", doc, alternate)
    doc = {"containers": [{"container": "preferred", "openvpn": {}}, container(minimal, "plain", "wireguard"), container(alternate, "awg-second")], "defaultContainer": "preferred"}
    good("fallback_awg_beats_first_wireguard", doc, alternate)
    good("fallback_first_wireguard", {"containers": [container(minimal, "plain", "wireguard"), container(alternate, "later", "wireguard")]})
    doc = {"containers": [container(minimal), container(alternate, "later")], "defaultContainer": "missing"}
    good("fallback_first_awg", doc)
    doc = {"containers": [container(minimal, "both")], "defaultContainer": "both"}
    doc["containers"][0]["wireguard"] = {"last_config": dumps({"config": alternate})}
    good("default_both_prefers_awg", doc)
    escaped = '# escaped "quote" \\ slash / and tab\t\n' + minimal
    good("config_escaping", document(escaped), escaped)
    unicode_text = "# Юникод ☃ 😀\n" + minimal
    good("unicode_escapes_and_surrogate_pair", document(unicode_text), unicode_text)
    doc = document(unicode_text)
    doc["containers"][0]["awg"]["last_config"] = json.dumps({"config": unicode_text}, ensure_ascii=False)
    good("unicode_raw_utf8", json.dumps(doc, ensure_ascii=False), unicode_text, compressed=False)
    doc = dumps(document(minimal)).replace('"containers"', '"conta\\u0069ners"').replace('"last_config"', '"last_\\u0063onfig"')
    good("escaped_required_keys", doc)
    dns = minimal.replace("[Interface]\n", "[Interface]\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\n")
    good("dns_placeholders", document(dns), dns)
    dns = minimal.replace("[Interface]\n", "[Interface]\n\tDNS\t= $PRIMARY_DNS\t, $SECONDARY_DNS\r\n")
    good("dns_placeholders_whitespace", document(dns), dns)
    # Exercise all possible base64 tail lengths, with and without optional '='.
    for remainder in range(3):
        for compressed in (False, True):
            for padding in (False, True):
                for fill in range(100):
                    doc = document(minimal, padding_marker="x" * fill)
                    data = dumps(doc).encode("ascii")
                    payload = struct.pack(">I", len(data)) + zlib.compress(data) if compressed else data
                    if len(payload) % 3 == remainder:
                        good(f"tail_{remainder}_{'zlib' if compressed else 'raw'}_{'padded' if padding else 'bare'}", doc, compressed=compressed, padding=padding)
                        break
                else:
                    raise AssertionError("cannot construct base64 tail")
    # Whitespace before the top-level object and RFC 8259 scalar values in ignored fields.
    good("raw_leading_whitespace_and_scalars", " \t\r\n" + dumps(document(minimal, unused=[None, True, False, -0.5e12, {"x": "ok"}])) + "\n", compressed=False)
    good("empty_server_access_fields", document(minimal, userName="", password="", privateKey=None))
    doc = document(minimal)
    doc["unused"] = [[[[[[[[[[[[[[0]]]]]]]]]]]]]]  # root + 14 arrays <= depth 16
    good("depth_limit_valid", doc)
    # Values in individual fields are deliberately unusable: config is the only source.
    doc = document(minimal)
    doc["containers"][0]["awg"]["last_config"] = dumps({"config": minimal, "client_priv_key": "not-a-key", "server_pub_key": "not-a-key", "hostName": "ignored.invalid", "port": -1})
    good("only_config_is_used", doc)
    large = minimal + ("#" + "x" * 4094 + "\n") * 15
    large += "#" + "x" * (65536 - len(large) - 2) + "\n"
    assert len(large) == 65536
    good("config_exact_limit", document(large), large)
    doc = document(minimal)
    filler = 262144 - len(dumps({**doc, "unused": ""}).encode("ascii"))
    doc["unused"] = "x" * filler
    assert len(dumps(doc).encode("ascii")) == 262144
    good("json_exact_limit", doc)

    # Wrapper validation (big-endian qCompress length + RFC 1950 zlib).
    raw = dumps(document(minimal)).encode("ascii")
    payload = struct.pack(">I", len(raw)) + zlib.compress(raw)
    bad("garbage", b"\0\0\0\x01not-json", "zlib_header", compressed=False)
    bad("wrong_adler", None, "adler", payload=payload[:-1] + bytes([payload[-1] ^ 1]))
    bad("length_mismatch", None, "length", payload=struct.pack(">I", len(raw) + 1) + payload[4:])
    bad("declared_bomb", None, "output_limit", status="NC_LIMIT", payload=struct.pack(">I", 262145) + payload[4:])
    bomb = b" " * 262145
    bad("actual_bomb", None, "output_limit", status="NC_LIMIT", payload=struct.pack(">I", 262144) + zlib.compress(bomb))
    bad("zlib_trailing_data", None, "trailing_data", payload=payload + b"x")
    for name, header in (("bad_method", b"\x79\x18"), ("bad_header_checksum", b"\x78\x00"), ("fdict", b"\x78\x20"), ("bad_window", b"\x88\x1c")):
        bad(name, None, "zlib_header", payload=payload[:4] + header + payload[6:])
    for name, data in (
        ("json_array_root", "[]"),
        ("json_trailing", dumps(document(minimal)) + "null"),
        ("json_leading_zero", '{"unused":01}'),
        ("json_incomplete_fraction", '{"unused":1.}'),
        ("json_incomplete_exponent", '{"unused":1e+}'),
        ("json_plus_number", '{"unused":+1}'),
        ("json_nan", '{"unused":NaN}'),
        ("json_trailing_comma", '{"unused":[1,]}'),
        ("json_missing_colon", '{"unused" 1}'),
        ("json_bad_escape", '{"unused":"\\q"}'),
        ("json_control", '{"unused":"a\x01b"}'),
        ("json_unescaped_lf", '{"unused":"a\nb"}'),
        ("json_high_surrogate", '{"unused":"\\ud800"}'),
        ("json_low_surrogate", '{"unused":"\\udc00"}'),
        ("json_reversed_surrogates", '{"unused":"\\udc00\\ud800"}'),
        ("json_short_unicode", '{"unused":"\\u123"}'),
        ("json_invalid_hex", '{"unused":"\\u12xz"}'),
        ("json_invalid_utf8", b'{"unused":"\xc0\x80"}'),
        ("json_utf8_surrogate", b'{"unused":"\xed\xa0\x80"}'),
        ("json_utf8_out_of_range", b'{"unused":"\xf4\x90\x80\x80"}'),
        ("json_utf8_truncated", b'{"unused":"\xf0\x9f"}'),
    ):
        bad(name, data)
    bad("json_too_deep", '{"unused":' + '[' * 16 + '0' + ']' * 16 + '}', "json_depth")
    doc = dumps(document(minimal))
    bad("duplicate_top", doc[:-1] + ',"containers":[]}', "json_duplicate")
    bad("duplicate_escaped_top", doc[:-1] + ',"conta\\u0069ners":[]}', "json_duplicate")
    duplicate = '{"containers":[{"container":"a","container":"a","awg":{"last_config":' + dumps(dumps({"config": minimal})) + '}}]}'
    bad("duplicate_container", duplicate, "json_duplicate")
    duplicate = '{"containers":[{"container":"a","awg":{"last_config":' + dumps(dumps({"config": minimal})) + ',"last_config":"{}"}}]}'
    bad("duplicate_protocol", duplicate, "json_duplicate")
    nested = '{"config":' + dumps(minimal) + ',"config":"ignored"}'
    bad("duplicate_last_config", dumps({"containers": [{"container": "a", "awg": {"last_config": nested}}]}), "json_duplicate")
    for name, value in (("last_config_object", {}), ("last_config_null", None), ("last_config_number", 7)):
        bad(name, dumps({"containers": [{"container": "a", "awg": {"last_config": value}}]}), "last_config")
    bad("last_config_missing", dumps({"containers": [{"container": "a", "awg": {}}]}), "last_config")
    bad("invalid_nested_json", dumps({"containers": [{"container": "a", "awg": {"last_config": "{oops"}}]}))
    bad("nested_json_trailing", dumps({"containers": [{"container": "a", "awg": {"last_config": dumps({"config": minimal}) + "{}"}}]}))
    bad("nested_json_not_object", dumps({"containers": [{"container": "a", "awg": {"last_config": "[]"}}]}))
    for name, nested in (("missing_config", {}), ("config_not_string", {"config": 3}), ("individual_fields_only", {"client_priv_key": "not-a-key", "server_pub_key": "not-a-key", "client_ip": "10.0.0.1"})):
        bad(name, dumps({"containers": [{"container": "a", "awg": {"last_config": dumps(nested)}}]}), "config_missing")
    for name, doc in (("no_containers", {}), ("containers_not_array", {"containers": {}}), ("empty_containers", {"containers": []}), ("no_awg_container", {"containers": [{"container": "amnezia-openvpn", "openvpn": {}}]})):
        bad(name, dumps(doc), "no_awg_container")
    for field in ("userName", "password", "sshKey", "privateKey", "ssh_key", "private_key", "sshPassword", "private-key", "keyPassword", "login", "passphrase", "sshPrivateKey"):
        bad("server_access_" + field.replace("-", "_"), dumps(document(minimal, **{field: "public synthetic marker"})), "server_access")
    bad("server_access_numeric", dumps(document(minimal, userName=1)), "server_access")
    bad("server_access_before_bad_config", dumps({"containers": [{"container": "a", "awg": {"last_config": "{oops"}}], "password": "synthetic"}), "server_access")
    bad("server_access_escaped_key", dumps(document(minimal, userName="synthetic")).replace('"userName"', '"user\\u004eame"'), "server_access")
    for name, text in (("placeholder_private_key", minimal.replace("AQAAAA", "$AAAAA", 1)), ("placeholder_unknown_dns", minimal.replace("[Interface]\n", "[Interface]\nDNS=$OTHER_DNS\n")), ("placeholder_dns_prefix", minimal.replace("[Interface]\n", "[Interface]\nDNS=$PRIMARY_DNS_SUFFIX\n")), ("placeholder_endpoint", minimal.replace("127.0.0.1:51820", "$HOST:51820"))):
        bad(name, dumps(document(text)), "config_placeholder")
    text = minimal + "#" + "x" * 65536
    bad("config_over_limit", dumps(document(text)), "output_limit", status="NC_LIMIT")
    return {"public_synthetic": True, "source": "Python stdlib json, zlib, struct, base64", "records": records, "failures": failures}


def render_header(fixture):
    lines = ["/* Generated by tests/tooling/config_vpn_vectors.py; public synthetic data only. */", "#ifndef NC_CONFIG_VPN_FIXTURES_H", "#define NC_CONFIG_VPN_FIXTURES_H", "#include <stddef.h>", "typedef struct { const char *name, *text, *line; } nc_config_vpn_fixture;", "typedef struct { const char *name, *line, *reason; nc_status status; } nc_config_vpn_failure;"]
    for record in fixture["records"]:
        symbol = record["name"]
        for field in ("text", "line"):
            lines.append(f"static const char nc_config_vpn_{symbol}_{field}[] =")
            value = record[field]
            lines.extend("    " + json.dumps(value[i:i + 76], ensure_ascii=False) for i in range(0, len(value), 76))
            lines[-1] += ";"
    lines.append("static const nc_config_vpn_fixture nc_config_vpn_fixtures[] = {")
    for record in fixture["records"]:
        symbol = record["name"]
        lines.append(f'    {{"{symbol}", nc_config_vpn_{symbol}_text, nc_config_vpn_{symbol}_line}},')
    lines.extend(["};", "static const size_t nc_config_vpn_fixture_count = sizeof nc_config_vpn_fixtures / sizeof nc_config_vpn_fixtures[0];"])
    for index, failure in enumerate(fixture["failures"]):
        lines.append(f"static const char nc_config_vpn_failure_{index}[] =")
        value = failure["line"]
        lines.extend("    " + json.dumps(value[i:i + 76]) for i in range(0, len(value), 76))
        lines[-1] += ";"
    lines.append("static const nc_config_vpn_failure nc_config_vpn_failures[] = {")
    for index, failure in enumerate(fixture["failures"]):
        lines.append(f'    {{"{failure["name"]}", nc_config_vpn_failure_{index}, "{failure["reason"]}", {failure["status"]}}},')
    lines.extend(["};", "static const size_t nc_config_vpn_failure_count = sizeof nc_config_vpn_failures / sizeof nc_config_vpn_failures[0];", "#endif", ""])
    return "\n".join(lines)


if __name__ == "__main__":
    fixture = make_fixtures()
    (ROOT / "tests/fixtures/config-vpn.json").write_text(json.dumps(fixture, ensure_ascii=True, indent=2) + "\n", encoding="ascii")
    (ROOT / "tests/config_vpn_fixtures.h").write_text(render_header(fixture), encoding="utf-8")
