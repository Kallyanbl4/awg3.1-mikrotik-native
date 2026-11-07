"""Offline checks of the shipped RouterOS manager; no router or real keys.

These checks catch structural and ownership regressions. They are deliberately
not a RouterOS interpreter: import/runtime behaviour needs a real RouterOS 7.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = (ROOT / "docs/awg.rsc", ROOT / "docs/install.rsc")


def tokens(source):
    """Yield (kind, text, offset), keeping quoted strings and ignoring comments."""
    i = 0
    while i < len(source):
        start = i
        char = source[i]
        if char.isspace():
            i += 1
        elif char == "#":
            end = source.find("\n", i)
            i = len(source) if end < 0 else end
        elif char == '"':
            i += 1
            while i < len(source):
                if source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    yield "string", source[start:i], start
                    break
                else:
                    i += 1
            else:
                raise ValueError(f"unterminated string at {start}")
        elif char in "{}[]();=":
            i += 1
            yield "punct", char, start
        else:
            while i < len(source) and not source[i].isspace() and source[i] not in '#"{}[]();=':
                i += 1
            yield "word", source[start:i], start


def balanced(source):
    stack = []
    pairs = {"}": "{", "]": "[", ")": "("}
    for kind, value, offset in tokens(source):
        if kind != "punct":
            continue
        if value in "{[(":
            stack.append((value, offset))
        elif value in "}])":
            if not stack or stack.pop()[0] != pairs[value]:
                raise ValueError(f"unmatched {value} at {offset}")
    if stack:
        raise ValueError(f"unclosed delimiter at {stack[-1][1]}")


def without_comments(source):
    """Replace comments only; quoted command strings remain available to checks."""
    spans = list(tokens(source))
    result = [" "] * len(source)
    for _, value, offset in spans:
        result[offset:offset + len(value)] = value
    for offset, value in enumerate(source):
        if value == "\n":
            result[offset] = "\n"
    return "".join(result)


def removal_selectors(source):
    """Audit loop-bound removal IDs and return (menu, exact selector) pairs."""
    ends = {}
    stack = []
    for kind, value, offset in tokens(source):
        if kind == "punct" and value == "{":
            stack.append(offset)
        elif kind == "punct" and value == "}":
            if not stack:
                raise ValueError("unbalanced removal scope")
            ends[stack.pop()] = offset
    owners = []
    loops = re.finditer(r":foreach\s+(\w+)\s+in=\[(/[-\w/]+)/find([^\]]*)\]\s+do=\{", source)
    for match in loops:
        variable, menu, selector = match.groups()
        body = source[match.end():ends[match.end() - 1]]
        if not re.search(re.escape(menu) + r"/remove\s+\$" + re.escape(variable) + r"\b", body):
            continue
        if not re.search(r"\bwhere\b.*\b(?:name|comment|list|connection-mark)\s*=", selector) or "~" in selector:
            raise ValueError(f"unscoped removal in {menu}: {selector}")
        owners.append((menu, selector))
    return owners


def block_at(source, start):
    """Return the lexical body and end offset of a block starting at '{'."""
    depth = 0
    for kind, value, offset in tokens(source[start:]):
        if kind == "punct" and value == "{":
            depth += 1
        elif kind == "punct" and value == "}":
            depth -= 1
            if not depth:
                return source[start + 1:start + offset], start + offset + 1
    raise ValueError("unclosed block")


class RouterOSLexerTests(unittest.TestCase):
    def test_address_prefix_is_not_required_to_be_32(self):
        text = (ROOT / "docs/awg.rsc").read_text(encoding="utf8")
        self.assertNotIn('$planAddress ~ "^[0-9.]+/32', text)
        self.assertIn('[:find $planAddress "/"]] . "/32")', text)

    def test_route_off_drops_marked_connections_and_server_access_gets_a_clear_message(self):
        text = (ROOT / "docs/awg.rsc").read_text(encoding="utf8")
        off = text[text.index(":local routeOff do={"):text.index(":local applyRoute do={")]
        self.assertIn('/ip/firewall/connection/find where connection-mark="awg-conn"', off)
        self.assertIn('$reason = "server_access"', text)

    def test_routeros_quirks_found_on_a_real_router_stay_fixed(self):
        text = (ROOT / "docs/awg.rsc").read_text(encoding="utf8")
        # :local x $x replaces a named argument with an empty value.
        self.assertEqual(re.findall(r':local (\w+) \$\1\b', text), [])
        # A bare :return is an error ("missing value(s)") that :onerror catches.
        self.assertEqual(re.findall(r':return\s*[;}\n]', text), [])
        # :error text reaches a handler with "(:error; line N)" appended, so never compare it exactly.
        self.assertEqual(re.findall(r'\$failure\s*!?=\s*"', text), [])

    def test_function_arguments_do_not_carry_an_escaped_dollar_in_a_bare_string(self):
        # RouterOS 7.25.1: $func "text \\$x" is a syntax error, $func ("text \\$x") and :put "text \\$x" work.
        for name in ("docs/awg.rsc", "docs/install.rsc"):
            text = (ROOT / name).read_text(encoding="utf8")
            self.assertEqual(re.findall(r'\$[a-zA-Z]+ "(?:[^"\\\\]|\\\\.)*\\\\\$', text), [], name)

    def test_quoted_brackets_comments_and_escaped_quotes(self):
        balanced(':global f do={ :put "[ } # \\\""; # ] }\n :put "ok" }')

    def test_unbalanced_or_unterminated_input_is_rejected(self):
        for source in ('{ [ } ]', '{', ':put "unfinished', ':put "escape\\'):
            with self.subTest(source=source), self.assertRaises(ValueError):
                balanced(source)

    def test_loop_removal_requires_an_exact_selector(self):
        source = ':foreach id in=[/container/find where name="awg" comment="awg"] do={ /container/remove $id }'
        self.assertEqual(removal_selectors(source), [("/container", ' where name="awg" comment="awg"')])
        for selector in ("", ' where comment~"awg"', ' where running=true'):
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                removal_selectors(source.replace(' where name="awg" comment="awg"', selector))


class AwgScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {path.name: path.read_text(encoding="utf-8") for path in SCRIPTS}
        cls.source = {name: without_comments(value) for name, value in cls.raw.items()}

    def test_balanced_delimiters_outside_strings(self):
        for name, source in self.raw.items():
            with self.subTest(file=name):
                balanced(source)

    def test_every_fetch_checks_certificate(self):
        count = 0
        for name, source in self.source.items():
            for match in re.finditer(r"/tool/fetch\b([^\n;}]*)", source):
                count += 1
                with self.subTest(file=name, offset=match.start()):
                    self.assertIn("check-certificate=yes", re.sub(r"\s*=\s*", "=", match.group()))
        self.assertGreaterEqual(count, 3)

    def test_no_broad_removal_or_regex_ownership(self):
        for name, source in self.source.items():
            with self.subTest(file=name):
                self.assertNotRegex(source, r"\bcomment\s*~")
                self.assertNotRegex(source, r"/remove\s*\[\s*(?:/[\w/-]+/)?find\s*\]")
                # Every inline find used for removal needs an exact selector.
                for match in re.finditer(r"/remove\s*\[([^\]]+)\]", source):
                    self.assertRegex(match.group(1), r"\b(?:name|comment|list)\s*=")
                    self.assertNotIn("~", match.group(1))
                for match in re.finditer(r"/[\w/-]+/remove\b([^\n;}]*)", source):
                    self.assertRegex(match.group(1).strip(), r"^(?:\$[\w]+|\[)")
                self.assertTrue(removal_selectors(source) or name == "install.rsc")

    def test_each_created_object_has_an_exact_cleanup_selector(self):
        combined = "\n".join(self.source.values())
        selectors = removal_selectors(self.source["awg.rsc"])
        creations = list(re.finditer(r"(/[-\w/]+)/add\b([^\n]*)", combined))
        self.assertGreater(len(creations), 15)
        for match in creations:
            menu, arguments = match.groups()
            # Files have dynamic disk paths and are checked separately below.
            if menu == "/file":
                continue
            owner = re.search(r'\b(comment|name|list)=("[^"\n]+")', arguments)
            self.assertIsNotNone(owner, f"{menu} has no explicit owner")
            key, value = owner.groups()
            self.assertTrue(any(path == menu and f"{key}={value}" in selector
                                for path, selector in selectors), f"missing cleanup for {menu} {key}={value}")
        self.assertIn("/file/remove", combined)
        for filename in ("awg-probe-root", "image.tar.gz", "image-new.tar.gz", "awg-new.rsc"):
            self.assertIn(filename, self.source["awg.rsc"])

    def test_installer_checks_environment_before_mutation_and_keeps_network_untouched(self):
        source = self.source["install.rsc"]
        self.assertLess(len(self.raw["awg.rsc"].encode("utf-8")), 64000,
                        "the library must fit fetch output=user and file contents")
        first_mutation = source.index("/system/script/add")
        preflight = source[:first_mutation]
        for check in ("/system/resource/get version", 'name="container" disabled=no',
                      "/system/device-mode/get container", "/system/device-mode/get fetch",
                      "/system/device-mode/get scheduler", '"arm"', '"arm64"', ":parse $body"):
            self.assertIn(check, preflight)
        self.assertNotRegex(source, r"/(?:interface|ip|routing|container)/(?:[\w/-]+/)?(?:add|set|remove|start|stop)\b")
        self.assertIn('name="awg-lib"', source)
        self.assertIn('name="awg-startup"', source)
        self.assertIn('on-event="/system/script/run awg-lib"', source)
        self.assertIn("start-time=startup", source)
        # A mismatched prefix length rejected every library in an early draft.
        for match in re.finditer(r'\[:pick \$\w+ 0 (\d+)\]\s*!=\s*"(# AWG-MANAGER-V1(?:\\[rn]|:)*)"', source):
            literal = match.group(2).replace(r"\r", "\r").replace(r"\n", "\n")
            self.assertEqual(int(match.group(1)), len(literal))

    def test_container_set_has_stop_wait_and_explicit_stopped_guard(self):
        source = self.source["awg.rsc"]
        count = 0
        for match in re.finditer(r"/container/set\s+(\$\w+)\b", source):
            count += 1
            target = re.escape(match.group(1))
            before = source[max(0, match.start() - 1800):match.start()]
            self.assertRegex(before, r"\$(?:stopWait|stop)\s+" + target + r"\b")
            self.assertRegex(before, r"\[/container/get\s+" + target + r"\s+stopped\]\s*!=\s*true")
        self.assertGreater(count, 0)
        self.assertRegex(source, r":while\s*\(\(\[/container/get \$cid stopped\] != true\)")

    def test_help_does_not_interpolate_the_function_and_settings_exclude_secrets(self):
        for name, source in self.source.items():
            for kind, value, _ in tokens(source):
                if kind == "string":
                    self.assertNotRegex(value, r"(?<!\\)\$awg\b", name)
        source = self.source["awg.rsc"]
        start = source.index(":local save do={")
        end = source.index(":local routeOff do={", start)
        saved = source[start:end]
        for secret in ("NC_CONFIG", "PrivateKey", "PresharedKey", "HeaderProtectionKey"):
            self.assertNotIn(secret, saved)

    def test_remove_without_peer_cannot_claim_foreign_files_or_environment(self):
        source = self.source["awg.rsc"]
        start = source.index(':if ($command = "remove") do={')
        body, _ = block_at(source, source.index("{", start))
        guard = body.index('($awgSettings->"owned") = "1"')
        guarded, end = block_at(body, body.index("{", guard))
        for deletion in ("$cleanupProbe", "$cleanupWork", "/file/remove"):
            self.assertIn(deletion, guarded)
            self.assertNotIn(deletion, body[end:])
        self.assertNotRegex(body[end:], r"/(?:ip|interface|routing|container)/[\w/-]*remove\b")
        claim = source.index(':set ($awgSettings->"owned") "1"')
        self.assertLess(source.index("$save", claim), source.index("/file/add", claim))

    def test_fresh_log_ids_and_safe_diagnostics_precede_working_container_changes(self):
        source = self.source["awg.rsc"]
        self.assertIn(':if ([:typeof [:find $oldLogs $lid]] = "nil")', source)
        self.assertIn('[:pick $message 0 11] = "awg-probe: "', source)
        self.assertIn("check_connect result=ok", source)
        self.assertNotRegex(source, r":put\s+\$(?:arg|arg2|line|message)\b")
        probe = source.index('name="awg-probe" comment="awg-probe" file=')
        commit = source.index(":local oldSettings", probe)
        before_commit = source[probe:commit]
        self.assertIn("--check-config --print-plan", before_commit)
        self.assertIn("--check-connect", before_commit)
        self.assertIn(":local oldLogs [/log/find]", before_commit)
        self.assertIn(":set oldLogs [/log/find]", before_commit)
        self.assertNotRegex(before_commit, r"\$(?:stopWait|startWait)\s+\$cid\b")

    def test_update_keeps_stopped_backup_until_commit_and_can_restore_library(self):
        source = self.source["awg.rsc"]
        renamed = source.index('name="awg-backup" comment="awg-update" start-on-boot=no')
        committed = source.index(":set committed true", renamed)
        cleanup = source.index(':if (($command = "update") && $committed)', committed)
        self.assertLess(renamed, committed)
        self.assertLess(committed, cleanup)
        self.assertIn("source=$oldBody", source[committed:cleanup])
        self.assertIn('name="awg-backup" comment="awg-update"', source[cleanup:])
        self.assertIn('/container/set $cid name="awg" comment="awg" start-on-boot=$oldBoot', source)
        self.assertNotIn("/container/remove", source[renamed:committed])

    def test_saved_script_and_startup_policies_allow_file_operations(self):
        for name, source in self.source.items():
            policies = re.findall(r"\bpolicy=([a-z,]+)", source)
            self.assertTrue(policies, name)
            for value in policies:
                with self.subTest(file=name, policies=value):
                    self.assertTrue({"ftp", "read", "write", "policy", "test", "sensitive"} <= set(value.split(",")))

    def test_cli_flags_are_known_to_the_client(self):
        manager = self.source["awg.rsc"]
        flags = set(re.findall(r"--[a-z][a-z0-9-]*", manager))
        client = (ROOT / "src/main.c").read_text(encoding="utf-8")
        known = set(re.findall(r'"(--[a-z][a-z0-9-]*)"', client))
        self.assertTrue(flags, "no client command found")
        self.assertFalse(flags - known, f"unknown CLI flags: {flags - known}")
        for required in ("--config-env NC_CONFIG", "--tun-writer thread", "--tun-writers 2",
                         "--udp-sender thread", "--udp-gso on", "--udp-service-diag off",
                         "--udp-syscall cheap", "--tun-writer-resume 8", "--udp-connect",
                         "--cpu-affinity auto", "--status-interval 300"):
            with self.subTest(flag=required):
                self.assertIn(required, manager)
        self.assertRegex(manager, r'architecture-name\]\s*=\s*"arm"[^\n]+--clock-source counter')


if __name__ == "__main__":
    unittest.main()
