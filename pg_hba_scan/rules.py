import ipaddress
from typing import List, NamedTuple, Optional, Tuple

from pg_hba_scan.parse import Address, Include, Item, Record, Rule

STRONG_METHODS = ("scram-sha-256", "cert", "gss", "reject")
WEAK_METHODS = ("password", "md5")
LOOPBACK = (ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network("::1/128"))
CHECKS = ("trust-method", "weak-method", "open-address", "shadowed")


class Finding(NamedTuple):
    check: str
    line: int
    shown: str
    note: str


def trust_note(rule: Rule) -> str:
    address = rule.address
    if address is None:
        return "loopback"
    if address.kind == "network" and address.network in LOOPBACK:
        return "loopback"
    if address.kind == "hostname" and address.value.lower() == "localhost":
        return "loopback"
    return "network"


def is_open(address: Optional[Address]) -> bool:
    if address is None:
        return False
    if address.kind == "all":
        return True
    return address.kind == "network" and address.network is not None and address.network.prefixlen == 0


def has_file_list(rule: Rule) -> bool:
    return any(item.kind == "file" for item in rule.databases + rule.users)


def item_covers(earlier: Item, later: Item, is_database: bool) -> bool:
    if earlier == Item("keyword", "all"):
        return not (is_database and later == Item("keyword", "replication"))
    return earlier.kind in ("name", "keyword") and earlier == later


def list_covers(earlier: Tuple[Item, ...], later: Tuple[Item, ...], is_database: bool) -> bool:
    return all(any(item_covers(a, b, is_database) for a in earlier) for b in later)


def address_covers(earlier: Optional[Address], later: Optional[Address]) -> bool:
    if earlier is None or later is None:
        return earlier is None and later is None
    if earlier.kind == "all":
        return True
    if earlier.kind != "network" or later.kind != "network":
        return False
    a = earlier.network
    b = later.network
    if a is None or b is None or a.version != b.version:
        return False
    return b.subnet_of(a)  # type: ignore[arg-type]


def type_covers(earlier: str, later: str) -> bool:
    return earlier == later or (earlier == "host" and later.startswith("host"))


def covers(earlier: Rule, later: Rule) -> bool:
    return (
        type_covers(earlier.conn, later.conn)
        and list_covers(earlier.databases, later.databases, True)
        and list_covers(earlier.users, later.users, False)
        and address_covers(earlier.address, later.address)
    )


def analyze(records: List[Record]) -> List[Finding]:
    findings: List[Finding] = []
    seen: List[Rule] = []
    for record in records:
        if isinstance(record, Include):
            findings.append(Finding("not-followed", record.line, record.shown, "file not read"))
            continue
        rule = record
        listed = has_file_list(rule)
        if listed:
            findings.append(Finding("not-followed", rule.line, rule.shown, "@ list not read"))
        if rule.method == "trust":
            findings.append(Finding("trust-method", rule.line, rule.shown, trust_note(rule)))
        if rule.method in WEAK_METHODS:
            findings.append(Finding("weak-method", rule.line, rule.shown, rule.method))
        if is_open(rule.address) and rule.method not in STRONG_METHODS:
            findings.append(Finding("open-address", rule.line, rule.shown, "method " + rule.method))
        if not listed:
            for earlier in seen:
                if covers(earlier, rule):
                    findings.append(Finding("shadowed", rule.line, rule.shown, "covered by line %d" % earlier.line))
                    break
            seen.append(rule)
    return findings
