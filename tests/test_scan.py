import io
import os
from pathlib import Path
import unittest
from unittest import mock
from typing import Callable, List, Optional, Tuple

from pg_hba_scan import cli
from pg_hba_scan.parse import show

ROOT = Path(__file__).resolve().parent.parent


class ScanTests(unittest.TestCase):
    def assert_scan(self, text: str, output: str, code: int) -> None:
        self.assertEqual(cli.scan_text(text), (output, code))

    def assert_sample(self, filename: str, output: str, code: int) -> None:
        out, err = io.StringIO(), io.StringIO()
        result = cli.main([str(ROOT / "samples" / filename)], io.BytesIO(b""), out, err)
        self.assertEqual((out.getvalue(), err.getvalue(), result), (output, "", code))

    def test_sample_clean_exit_0(self) -> None:
        self.assert_sample('clean.conf', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_sample_pgedge_trust_block_exit_1(self) -> None:
        self.assert_sample('pgedge-trust.conf', 'trust-method line 3: local all all trust (loopback)\ntrust-method line 4: host all all 127.0.0.1/32 trust (loopback)\ntrust-method line 5: host all all ::1/128 trust (loopback)\ntrust-method line 6: local replication all trust (loopback)\ntrust-method line 7: host replication all 127.0.0.1/32 trust (loopback)\ntrust-method line 8: host replication all ::1/128 trust (loopback)\nshadowed line 10: local all app_admin scram-sha-256 (covered by line 3)\nshadowed line 11: host all app_user 127.0.0.1/32 scram-sha-256 (covered by line 4)\nshadowed line 12: hostssl app_db app_user ::1/128 scram-sha-256 (covered by line 5)\nshadowed line 13: local replication app_repl scram-sha-256 (covered by line 6)\nsummary: 10 findings, 0 not-followed\n', 1)

    def test_sample_weak_method_exit_1(self) -> None:
        self.assert_sample('weak-method.conf', 'weak-method line 2: local all app_admin md5 (md5)\nweak-method line 3: hostssl sales_db app_user 192.0.2.0/24 password (password)\nsummary: 2 findings, 0 not-followed\n', 1)

    def test_sample_open_address_exit_1(self) -> None:
        self.assert_sample('open-address.conf', 'weak-method line 2: host all all 0.0.0.0/0 md5 (md5)\nopen-address line 2: host all all 0.0.0.0/0 md5 (method md5)\nopen-address line 3: hostssl all app_user ::/0 ident (method ident)\nshadowed line 4: host sales_db all 0.0.0.0 0.0.0.0 scram-sha-256 (covered by line 2)\ntrust-method line 5: host all all all trust (network)\nopen-address line 5: host all all all trust (method trust)\nsummary: 6 findings, 0 not-followed\n', 1)

    def test_sample_no_false_shadow_exit_0(self) -> None:
        self.assert_sample('no-false-shadow.conf', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_sample_include_not_followed_exit_0(self) -> None:
        self.assert_sample('include.conf', 'not-followed line 2: include extra-rules.conf (file not read)\nnot-followed line 3: include_dir conf.d (file not read)\nnot-followed line 4: host @app_dbs.txt all 10.0.0.0/8 scram-sha-256 (@ list not read)\nsummary: 0 findings, 3 not-followed\n', 0)

    def test_sample_unparsed_exit_2(self) -> None:
        self.assert_sample('unparsed.conf', 'unparsed line 3: host all all 10.0.0.0/8 letmein (unknown method)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_trust_local_is_loopback(self) -> None:
        self.assert_scan('local all all trust\n', 'trust-method line 1: local all all trust (loopback)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_ipv4_loopback(self) -> None:
        self.assert_scan('host all all 127.0.0.1/32 trust\n', 'trust-method line 1: host all all 127.0.0.1/32 trust (loopback)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_ipv6_loopback(self) -> None:
        self.assert_scan('host all all ::1/128 trust\n', 'trust-method line 1: host all all ::1/128 trust (loopback)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_localhost_name_is_loopback(self) -> None:
        self.assert_scan('host all all LocalHost trust\n', 'trust-method line 1: host all all LocalHost trust (loopback)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_mask_form_loopback(self) -> None:
        self.assert_scan('host all all 127.0.0.1 255.255.255.255 trust\n', 'trust-method line 1: host all all 127.0.0.1 255.255.255.255 trust (loopback)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_wider_loopback_range_is_network(self) -> None:
        self.assert_scan('host all all 127.0.0.0/8 trust\n', 'trust-method line 1: host all all 127.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_private_range_is_network(self) -> None:
        self.assert_scan('hostssl all all 10.0.0.0/8 trust\n', 'trust-method line 1: hostssl all all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_trust_hostname_is_network(self) -> None:
        self.assert_scan('host all all db.example.test trust\n', 'trust-method line 1: host all all db.example.test trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_weak_md5_local(self) -> None:
        self.assert_scan('local all app_admin md5\n', 'weak-method line 1: local all app_admin md5 (md5)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_weak_password_host(self) -> None:
        self.assert_scan('hostssl sales_db app_user 192.0.2.0/24 password\n', 'weak-method line 1: hostssl sales_db app_user 192.0.2.0/24 password (password)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_weak_scram_is_clean(self) -> None:
        self.assert_scan('host all app_user 2001:db8::/32 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_open_all_with_md5(self) -> None:
        self.assert_scan('host all all all md5\n', 'weak-method line 1: host all all all md5 (md5)\nopen-address line 1: host all all all md5 (method md5)\nsummary: 2 findings, 0 not-followed\n', 1)

    def test_text_open_ipv4_zero_with_ident(self) -> None:
        self.assert_scan('host all all 0.0.0.0/0 ident\n', 'open-address line 1: host all all 0.0.0.0/0 ident (method ident)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_open_ipv6_zero_with_ldap_option(self) -> None:
        self.assert_scan('hostnossl all all ::/0 ldap ldapserver=ldap.example.test\n', 'open-address line 1: hostnossl all all ::/0 ldap ldapserver=ldap.example.test (method ldap)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_open_ipv6_zero_spelled_long(self) -> None:
        self.assert_scan('hostgssenc all all ::0/0 pam\n', 'open-address line 1: hostgssenc all all ::0/0 pam (method pam)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_open_mask_form_zero(self) -> None:
        self.assert_scan('hostnogssenc all all 0.0.0.0 0.0.0.0 radius\n', 'open-address line 1: hostnogssenc all all 0.0.0.0 0.0.0.0 radius (method radius)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_open_strong_methods_are_clean(self) -> None:
        self.assert_scan('host db1 all all scram-sha-256\nhost db2 all 0.0.0.0/0 cert\nhostssl db3 all ::/0 gss\nhost db4 all all reject\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_open_samenet_is_not_open(self) -> None:
        self.assert_scan('host all all samenet ident\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_open_local_is_never_open(self) -> None:
        self.assert_scan('local all all peer\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_identical_line(self) -> None:
        self.assert_scan('host app_db app_user 10.0.0.0/8 scram-sha-256\nhost app_db app_user 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host app_db app_user 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_host_covers_hostssl(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\nhostssl all all 10.0.0.0/8 cert\n', 'shadowed line 2: hostssl all all 10.0.0.0/8 cert (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_host_covers_hostnogssenc(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\nhostnogssenc all all 10.1.0.0/16 scram-sha-256\n', 'shadowed line 2: hostnogssenc all all 10.1.0.0/16 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_hostssl_does_not_cover_host(self) -> None:
        self.assert_scan('hostssl all all 10.0.0.0/8 scram-sha-256\nhost all all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_hostssl_does_not_cover_hostnossl(self) -> None:
        self.assert_scan('hostssl all all 10.0.0.0/8 scram-sha-256\nhostnossl all all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_hostssl_covers_hostssl(self) -> None:
        self.assert_scan('hostssl all all 10.0.0.0/8 scram-sha-256\nhostssl all all 10.0.0.0/8 cert\n', 'shadowed line 2: hostssl all all 10.0.0.0/8 cert (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_local_and_host_do_not_cover_each_other(self) -> None:
        self.assert_scan('local all all peer\nhost all all 127.0.0.1/32 scram-sha-256\nhost all all all reject\nlocal all all scram-sha-256\n', 'shadowed line 4: local all all scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_wider_cidr_covers_narrower(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\nhost all all 10.1.0.0/16 scram-sha-256\n', 'shadowed line 2: host all all 10.1.0.0/16 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_narrower_cidr_first_is_clean(self) -> None:
        self.assert_scan('host all all 10.1.0.0/16 scram-sha-256\nhost all all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_ipv4_never_covers_ipv6(self) -> None:
        self.assert_scan('host all all 0.0.0.0/0 reject\nhost all all ::1/128 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_ipv4_zero_does_not_cover_all(self) -> None:
        self.assert_scan('host all all 0.0.0.0/0 reject\nhost all all all scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_all_address_covers_hostname(self) -> None:
        self.assert_scan('host all all all reject\nhost all all db.example.test scram-sha-256\n', 'shadowed line 2: host all all db.example.test scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_all_address_covers_samenet(self) -> None:
        self.assert_scan('host all all all reject\nhost all all samenet scram-sha-256\n', 'shadowed line 2: host all all samenet scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_hostname_never_covers(self) -> None:
        self.assert_scan('host all all db.example.test scram-sha-256\nhost all all db.example.test scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_samehost_never_covers(self) -> None:
        self.assert_scan('host all all samehost scram-sha-256\nhost all all 192.0.2.10/32 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_samenet_never_covers(self) -> None:
        self.assert_scan('host all all samenet scram-sha-256\nhost all all samenet scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_mask_form_equals_cidr(self) -> None:
        self.assert_scan('host all all 10.0.0.0 255.0.0.0 scram-sha-256\nhost all all 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host all all 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_host_bits_are_masked(self) -> None:
        self.assert_scan('host all all 10.1.2.3/8 scram-sha-256\nhost all all 10.9.0.0/16 scram-sha-256\n', 'shadowed line 2: host all all 10.9.0.0/16 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_all_database_does_not_cover_replication(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\nhost replication all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_replication_covers_replication(self) -> None:
        self.assert_scan('local replication all peer\nlocal replication app_repl scram-sha-256\n', 'shadowed line 2: local replication app_repl scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_all_database_covers_list_without_replication(self) -> None:
        self.assert_scan('local all all peer\nlocal app_db,sameuser all scram-sha-256\nlocal app_db,replication all scram-sha-256\n', 'shadowed line 2: local app_db,sameuser all scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_named_database_covers_same_name(self) -> None:
        self.assert_scan('host app_db all 10.0.0.0/8 scram-sha-256\nhost app_db app_user 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host app_db app_user 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_other_database_is_clean(self) -> None:
        self.assert_scan('host app_db all 10.0.0.0/8 scram-sha-256\nhost sales_db all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_quoted_name_equals_unquoted(self) -> None:
        self.assert_scan('host "app_db" all 10.0.0.0/8 scram-sha-256\nhost app_db all 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host app_db all 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_quoted_all_is_only_a_name(self) -> None:
        self.assert_scan('host "all" all 10.0.0.0/8 scram-sha-256\nhost app_db all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_list_covers_its_member(self) -> None:
        self.assert_scan('host app_db,sales_db all 10.0.0.0/8 scram-sha-256\nhost sales_db all 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host sales_db all 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_member_does_not_cover_list(self) -> None:
        self.assert_scan('host sales_db all 10.0.0.0/8 scram-sha-256\nhost app_db,sales_db all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_group_never_covers(self) -> None:
        self.assert_scan('host all +app_ops 10.0.0.0/8 scram-sha-256\nhost all app_ops 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_all_user_covers_group(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\nhost all +app_ops 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host all +app_ops 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_regex_never_covers(self) -> None:
        self.assert_scan('host "/^app" all 10.0.0.0/8 scram-sha-256\nhost app_db all 10.0.0.0/8 scram-sha-256\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_shadow_all_database_covers_regex(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\nhost "/^app" all 10.0.0.0/8 scram-sha-256\n', 'shadowed line 2: host "/^app" all 10.0.0.0/8 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_names_first_covering_line(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 reject\nhost all all 0.0.0.0/0 reject\nhost all all 10.1.0.0/16 scram-sha-256\n', 'shadowed line 3: host all all 10.1.0.0/16 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_shadow_shadowed_rule_still_covers_later(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 reject\nhost all all 10.0.0.0/8 scram-sha-256\nhost all app_user 10.1.0.0/16 cert\n', 'shadowed line 2: host all all 10.0.0.0/8 scram-sha-256 (covered by line 1)\nshadowed line 3: host all app_user 10.1.0.0/16 cert (covered by line 1)\nsummary: 2 findings, 0 not-followed\n', 1)

    def test_text_shadow_at_list_rules_are_skipped(self) -> None:
        self.assert_scan('host @app_dbs.txt all all scram-sha-256\nhost app_db all 10.0.0.0/8 scram-sha-256\nhost app_db @app_users all scram-sha-256\n', 'not-followed line 1: host @app_dbs.txt all all scram-sha-256 (@ list not read)\nnot-followed line 3: host app_db @app_users all scram-sha-256 (@ list not read)\nsummary: 0 findings, 2 not-followed\n', 0)

    def test_text_shadow_include_line_does_not_break_order(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 scram-sha-256\ninclude_if_exists extra-rules.conf\nhost app_db all 10.1.0.0/16 scram-sha-256\n', 'not-followed line 2: include_if_exists extra-rules.conf (file not read)\nshadowed line 3: host app_db all 10.1.0.0/16 scram-sha-256 (covered by line 1)\nsummary: 1 findings, 1 not-followed\n', 1)

    def test_text_shadow_combines_with_other_checks(self) -> None:
        self.assert_scan('host all all all reject\nhost all all 0.0.0.0/0 md5\n', 'weak-method line 2: host all all 0.0.0.0/0 md5 (md5)\nopen-address line 2: host all all 0.0.0.0/0 md5 (method md5)\nshadowed line 2: host all all 0.0.0.0/0 md5 (covered by line 1)\nsummary: 3 findings, 0 not-followed\n', 1)

    def test_text_parse_comments_and_blank_lines_only(self) -> None:
        self.assert_scan('# only a comment\n\n   \n\t# indented comment\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_parse_trailing_comment(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 trust   # temporary\n', 'trust-method line 1: host all all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_parse_tabs_between_fields(self) -> None:
        self.assert_scan('host\tall\tall\t10.0.0.0/8\ttrust\n', 'trust-method line 1: host all all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_parse_quoted_field_with_space(self) -> None:
        self.assert_scan('host "app db" all 10.0.0.0/8 trust\n', 'trust-method line 1: host "app db" all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_parse_hash_inside_quotes_is_kept(self) -> None:
        self.assert_scan('host "app#db" all 10.0.0.0/8 trust\n', 'trust-method line 1: host "app#db" all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_parse_backslash_continuation(self) -> None:
        self.assert_scan('host all all \\\n10.0.0.0/8 trust\nlocal all all peer\n', 'trust-method line 1: host all all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_parse_backslash_continues_a_comment(self) -> None:
        self.assert_scan('# old rule removed \\\nhost all all 10.0.0.0/8 trust\nlocal all all peer\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_parse_crlf_line_endings(self) -> None:
        self.assert_scan('local all all trust\r\nhost all all 10.0.0.0/8 md5\r\n', 'trust-method line 1: local all all trust (loopback)\nweak-method line 2: host all all 10.0.0.0/8 md5 (md5)\nsummary: 2 findings, 0 not-followed\n', 1)

    def test_text_parse_options_after_method(self) -> None:
        self.assert_scan('hostssl all all 10.0.0.0/8 cert clientcert=verify-full map=certmap\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_parse_option_with_quoted_value(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 ldap ldapserver=ldap.example.test ldapsuffix=", dc=example, dc=test"\n', 'summary: 0 findings, 0 not-followed\n', 0)

    def test_text_parse_include_if_exists_and_include_dir(self) -> None:
        self.assert_scan('include_if_exists extra-rules.conf\ninclude_dir "conf.d"\n', 'not-followed line 1: include_if_exists extra-rules.conf (file not read)\nnot-followed line 2: include_dir "conf.d" (file not read)\nsummary: 0 findings, 2 not-followed\n', 0)

    def test_text_parse_non_ascii_quoted_name_is_shown_safely(self) -> None:
        self.assert_scan('host "café" all 10.0.0.0/8 trust\n', 'trust-method line 1: host "caf?" all 10.0.0.0/8 trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_parse_ipv6_mask_form(self) -> None:
        self.assert_scan('host all all 2001:db8:: ffff:ffff:: trust\n', 'trust-method line 1: host all all 2001:db8:: ffff:ffff:: trust (network)\nsummary: 1 findings, 0 not-followed\n', 1)

    def test_text_unparsed_unknown_connection_type(self) -> None:
        self.assert_scan('hosts all all 10.0.0.0/8 trust\n', 'unparsed line 1: hosts all all 10.0.0.0/8 trust (unknown connection type)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_quoted_connection_type(self) -> None:
        self.assert_scan('"host" all all 10.0.0.0/8 trust\n', 'unparsed line 1: "host" all all 10.0.0.0/8 trust (unknown connection type)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_method_is_case_sensitive(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8 Trust\n', 'unparsed line 1: host all all 10.0.0.0/8 Trust (unknown method)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_local_too_few_fields(self) -> None:
        self.assert_scan('local all trust\n', 'unparsed line 1: local all trust (too few fields)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_host_too_few_fields(self) -> None:
        self.assert_scan('host all all trust\n', 'unparsed line 1: host all all trust (too few fields)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_ip_without_mask(self) -> None:
        self.assert_scan('host all all 192.0.2.1 scram-sha-256\n', 'unparsed line 1: host all all 192.0.2.1 scram-sha-256 (bad mask)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_missing_method_after_mask(self) -> None:
        self.assert_scan('host all all 192.0.2.1 255.255.255.255\n', 'unparsed line 1: host all all 192.0.2.1 255.255.255.255 (missing method)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_bad_cidr(self) -> None:
        self.assert_scan('host all all 10.0.0.0/33 trust\n', 'unparsed line 1: host all all 10.0.0.0/33 trust (bad address)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_hostname_with_cidr(self) -> None:
        self.assert_scan('host all all db.example.test/24 trust\n', 'unparsed line 1: host all all db.example.test/24 trust (bad address)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_mask_family_mismatch(self) -> None:
        self.assert_scan('host all all 192.0.2.1 ffff:: trust\n', 'unparsed line 1: host all all 192.0.2.1 ffff:: trust (bad mask)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_noncontiguous_mask(self) -> None:
        self.assert_scan('host all all 10.0.0.0 255.0.255.0 trust\n', 'unparsed line 1: host all all 10.0.0.0 255.0.255.0 trust (bad mask)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_numeric_hostname(self) -> None:
        self.assert_scan('host all all 10.1 trust\n', 'unparsed line 1: host all all 10.1 trust (bad address)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_scoped_ipv6_address(self) -> None:
        self.assert_scan('host all all fe80::1%eth0/64 trust\n', 'unparsed line 1: host all all fe80::1%eth0/64 trust (bad address)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_address_list(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8,192.0.2.0/24 trust\n', 'unparsed line 1: host all all 10.0.0.0/8,192.0.2.0/24 trust (list not allowed here)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_unterminated_quote(self) -> None:
        self.assert_scan('host "app_db all 10.0.0.0/8 trust\n', 'unparsed line 1: host "app_db all 10.0.0.0/8 trust (unterminated quote)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_quote_inside_item(self) -> None:
        self.assert_scan('host app"db" all 10.0.0.0/8 trust\n', 'unparsed line 1: host app"db" all 10.0.0.0/8 trust (bad quoting)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_empty_quoted_item(self) -> None:
        self.assert_scan('host "" all 10.0.0.0/8 trust\n', 'unparsed line 1: host "" all 10.0.0.0/8 trust (bad quoting)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_empty_list_item(self) -> None:
        self.assert_scan('host app_db, all 10.0.0.0/8 trust\n', 'unparsed line 1: host app_db, all 10.0.0.0/8 trust (empty list item)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_bad_name_character(self) -> None:
        self.assert_scan('host app;db all 10.0.0.0/8 trust\n', 'unparsed line 1: host app;db all 10.0.0.0/8 trust (bad name)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_group_in_database_field(self) -> None:
        self.assert_scan('host +app_ops all 10.0.0.0/8 trust\n', 'unparsed line 1: host +app_ops all 10.0.0.0/8 trust (bad name)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_control_character(self) -> None:
        self.assert_scan('host all all 10.0.0.0/8\x00 trust\n', 'unparsed line 1: host all all 10.0.0.0/8? trust (control character)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_bad_option(self) -> None:
        self.assert_scan('hostssl all all 10.0.0.0/8 cert verify\n', 'unparsed line 1: hostssl all all 10.0.0.0/8 cert verify (bad option)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_include_with_two_files(self) -> None:
        self.assert_scan('include a.conf b.conf\n', 'unparsed line 1: include a.conf b.conf (include needs one file)\nsummary: not checked, 1 unparsed\n', 2)

    def test_text_unparsed_reports_every_bad_line_and_no_checks(self) -> None:
        self.assert_scan('host all all all trust\nhosts all all 10.0.0.0/8 trust\nlocal all trust\n', 'unparsed line 2: hosts all all 10.0.0.0/8 trust (unknown connection type)\nunparsed line 3: local all trust (too few fields)\nsummary: not checked, 2 unparsed\n', 2)

    def test_text_unparsed_long_line_is_cut(self) -> None:
        self.assert_scan('host dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd all bad/address trust\n', 'unparsed line 1: host ddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd... (bad address)\nsummary: not checked, 1 unparsed\n', 2)

    def test_show_keeps_printable_ascii(self) -> None:
        self.assertEqual(show('host all all 10.0.0.0/8 trust'), 'host all all 10.0.0.0/8 trust')

    def test_show_replaces_non_ascii_and_control(self) -> None:
        self.assertEqual(show('café\tx\x00'), 'caf??x?')

    def test_show_cuts_at_100_with_dots(self) -> None:
        self.assertEqual(show('x' * 100), 'x' * 100)
        self.assertEqual(show('x' * 101), 'x' * 100 + '...')

    def test_show_empty(self) -> None:
        self.assertEqual(show(''), '')

    def run_cli(self, args: List[str], data: bytes = b'', reader: Optional[Callable[[str, int], bytes]] = None) -> Tuple[str, str, int]:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(args, io.BytesIO(data), out, err, reader)
        return out.getvalue(), err.getvalue(), code

    def test_cli_stdin_dash(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'local all all trust\n'), ('trust-method line 1: local all all trust (loopback)\nsummary: 1 findings, 0 not-followed\n', '', 1))

    def test_cli_no_arguments(self) -> None:
        self.assertEqual(self.run_cli([]), ('', 'error: expected one FILE argument (or - for stdin)\n', 2))

    def test_cli_two_arguments(self) -> None:
        self.assertEqual(self.run_cli(['a.conf', 'b.conf']), ('', 'error: expected one FILE argument (or - for stdin)\n', 2))

    def test_cli_unknown_option(self) -> None:
        self.assertEqual(self.run_cli(['--help']), ('', 'error: unknown option\n', 2))

    def test_cli_unreadable_file(self) -> None:
        def fail(path: str, size: int) -> bytes:
            raise OSError()
        self.assertEqual(self.run_cli(['x.conf'], reader=fail), ('', 'error: cannot read input\n', 2))

    def test_cli_missing_sample_path(self) -> None:
        self.assertEqual(self.run_cli([str(ROOT / 'samples' / 'does-not-exist.conf')]), ('', 'error: cannot read input\n', 2))

    def test_cli_too_large_stdin(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'#' * 1048577), ('', 'error: input is too large\n', 2))

    def test_cli_exactly_at_limit_is_read(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'#' * 1048576), ('summary: 0 findings, 0 not-followed\n', '', 0))

    def test_cli_not_utf8(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'\xff\n'), ('', 'error: input is not UTF-8\n', 2))

    def test_cli_too_many_rules(self) -> None:
        with mock.patch.object(cli, 'RULE_LIMIT', 2):
            self.assertEqual(self.run_cli(['-'], b'local a all peer\nlocal b all peer\nlocal c all peer\n'), ('', 'error: too many rules\n', 2))
            self.assertEqual(self.run_cli(['-'], b'local a all peer\nlocal b all peer\n'), ('summary: 0 findings, 0 not-followed\n', '', 0))

    def test_cli_error_does_not_echo_input(self) -> None:
        result = self.run_cli(['-'], b'secretvalue\xff')
        self.assertEqual(result, ('', 'error: input is not UTF-8\n', 2))
        self.assertNotIn('secretvalue', result[0] + result[1])

    def test_cli_read_bytes_seam_gets_path_and_limit(self) -> None:
        calls = []
        def read(path: str, size: int) -> bytes:
            calls.append((path, size))
            return b'local all all peer\n'
        self.assertEqual(self.run_cli(['x.conf'], reader=read), ('summary: 0 findings, 0 not-followed\n', '', 0))
        self.assertEqual(calls, [('x.conf', 1048577)])

    def test_cli_main_module_block(self) -> None:
        source = (ROOT / 'pg_hba_scan' / '__main__.py').read_text()
        self.assertIn('if __name__ == "__main__":', source)
        self.assertIn('main(sys.argv[1:], sys.stdin.buffer, sys.stdout, sys.stderr)', source)

    def test_check_script_is_executable(self) -> None:
        self.assertTrue((ROOT / 'check').is_file())
        self.assertTrue(os.access(ROOT / 'check', os.X_OK))

    def test_code_has_no_forbidden_text(self) -> None:
        forbidden = ('os.environ', 'os.getenv', 'import os', 'subprocess', 'socket', 'urllib', 'tempfile', 'splitlines', 'eval(', 'exec(', 'psycopg')
        for path in (ROOT / 'pg_hba_scan').glob('*.py'):
            source = path.read_text()
            for item in forbidden:
                self.assertNotIn(item, source, str(path))
