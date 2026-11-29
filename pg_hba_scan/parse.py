import ipaddress
import re
from typing import List, NamedTuple, Optional, Tuple, Union

CONNECTION_TYPES = ("local", "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc")
INCLUDE_KEYWORDS = ("include", "include_if_exists", "include_dir")
METHODS = (
    "trust", "reject", "scram-sha-256", "md5", "password", "gss", "sspi", "ident",
    "peer", "ldap", "radius", "cert", "pam", "bsd", "oauth",
)
DATABASE_KEYWORDS = ("all", "sameuser", "samerole", "samegroup", "replication")
USER_KEYWORDS = ("all",)
NAME_RE = re.compile(r"[A-Za-z0-9_$.\-]+\Z")
GROUP_RE = re.compile(r"\+[A-Za-z0-9_$.\-]+\Z")
FILE_RE = re.compile(r"@[A-Za-z0-9_./\-]+\Z")
HOST_RE = re.compile(r"\.?[A-Za-z][A-Za-z0-9.\-]*\Z")
OPTION_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
SHOW_LIMIT = 100

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Ip = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ParseError(Exception):
    pass


class Item(NamedTuple):
    kind: str
    text: str


class Address(NamedTuple):
    kind: str
    value: str
    network: Optional[Network]


class Rule(NamedTuple):
    line: int
    shown: str
    conn: str
    databases: Tuple[Item, ...]
    users: Tuple[Item, ...]
    address: Optional[Address]
    method: str


class Include(NamedTuple):
    line: int
    shown: str


class Unparsed(NamedTuple):
    line: int
    shown: str
    reason: str


Record = Union[Rule, Include]


def show(text: str) -> str:
    safe = "".join(ch if " " <= ch <= "~" else "?" for ch in text)
    if len(safe) > SHOW_LIMIT:
        return safe[:SHOW_LIMIT] + "..."
    return safe


def check_characters(text: str) -> None:
    for ch in text:
        if (ch < " " and ch != "\t") or ch == "\x7f":
            raise ParseError("control character")


def split_fields(text: str) -> List[str]:
    fields: List[str] = []
    current: List[str] = []
    in_quote = False
    for ch in text:
        if in_quote:
            current.append(ch)
            if ch == '"':
                in_quote = False
        elif ch == '"':
            current.append(ch)
            in_quote = True
        elif ch == "#":
            break
        elif ch in " \t":
            if current:
                fields.append("".join(current))
                current = []
        else:
            current.append(ch)
    if in_quote:
        raise ParseError("unterminated quote")
    if current:
        fields.append("".join(current))
    return fields


def split_items(raw: str) -> List[str]:
    pieces: List[str] = []
    current: List[str] = []
    in_quote = False
    for ch in raw:
        if ch == '"':
            in_quote = not in_quote
            current.append(ch)
        elif ch == "," and not in_quote:
            pieces.append("".join(current))
            current = []
        else:
            current.append(ch)
    pieces.append("".join(current))
    return pieces


def unquote(piece: str) -> Tuple[str, bool]:
    if '"' not in piece:
        if piece == "":
            raise ParseError("empty list item")
        return piece, False
    if len(piece) >= 3 and piece[0] == '"' and piece[-1] == '"' and '"' not in piece[1:-1]:
        return piece[1:-1], True
    raise ParseError("bad quoting")


def single(raw: str) -> Tuple[str, bool]:
    pieces = split_items(raw)
    if len(pieces) != 1:
        raise ParseError("list not allowed here")
    return unquote(pieces[0])


def parse_item(piece: str, keywords: Tuple[str, ...], allow_group: bool) -> Item:
    value, quoted = unquote(piece)
    if value.startswith("/") and len(value) > 1:
        return Item("regex", value)
    if quoted:
        return Item("name", value)
    if value in keywords:
        return Item("keyword", value)
    if FILE_RE.match(value):
        return Item("file", value)
    if allow_group and GROUP_RE.match(value):
        return Item("group", value)
    if NAME_RE.match(value):
        return Item("name", value)
    raise ParseError("bad name")


def parse_list(raw: str, keywords: Tuple[str, ...], allow_group: bool) -> Tuple[Item, ...]:
    return tuple(parse_item(piece, keywords, allow_group) for piece in split_items(raw))


def to_ip(value: str) -> Optional[Ip]:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def mask_prefix(raw: str, version: int) -> int:
    value, quoted = single(raw)
    mask = None if quoted else to_ip(value)
    if mask is None or mask.version != version:
        raise ParseError("bad mask")
    bits = 32 if version == 4 else 128
    inverted = int(mask) ^ ((1 << bits) - 1)
    if inverted & (inverted + 1) != 0:
        raise ParseError("bad mask")
    return bits - inverted.bit_length()


def parse_address(fields: List[str], index: int) -> Tuple[Address, int]:
    value, quoted = single(fields[index])
    if quoted:
        if not HOST_RE.match(value):
            raise ParseError("bad address")
        return Address("hostname", value, None), index + 1
    if value in ("all", "samehost", "samenet"):
        return Address(value, value, None), index + 1
    if "%" in value:
        raise ParseError("bad address")
    if "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ParseError("bad address")
        return Address("network", value, network), index + 1
    ip = to_ip(value)
    if ip is not None:
        if index + 1 >= len(fields):
            raise ParseError("missing mask")
        prefix = mask_prefix(fields[index + 1], ip.version)
        network = ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False)
        return Address("network", value, network), index + 2
    if HOST_RE.match(value):
        return Address("hostname", value, None), index + 1
    raise ParseError("bad address")


def parse_record(fields: List[str], line: int) -> Record:
    shown = show(" ".join(fields))
    first = fields[0]
    if first in INCLUDE_KEYWORDS:
        if len(fields) != 2:
            raise ParseError("include needs one file")
        single(fields[1])
        return Include(line, shown)
    if first not in CONNECTION_TYPES:
        raise ParseError("unknown connection type")
    local = first == "local"
    if len(fields) < (4 if local else 5):
        raise ParseError("too few fields")
    databases = parse_list(fields[1], DATABASE_KEYWORDS, False)
    users = parse_list(fields[2], USER_KEYWORDS, True)
    address: Optional[Address] = None
    index = 3
    if not local:
        address, index = parse_address(fields, 3)
    if index >= len(fields):
        raise ParseError("missing method")
    method = fields[index]
    if method not in METHODS:
        raise ParseError("unknown method")
    for option in fields[index + 1:]:
        if not OPTION_RE.match(option):
            raise ParseError("bad option")
    return Rule(line, shown, first, databases, users, address, method)


def logical_lines(text: str) -> List[Tuple[int, str]]:
    physical = [part[:-1] if part.endswith("\r") else part for part in text.split("\n")]
    result: List[Tuple[int, str]] = []
    index = 0
    while index < len(physical):
        start = index + 1
        line = physical[index]
        index += 1
        while line.endswith("\\") and index < len(physical):
            line = line[:-1] + physical[index]
            index += 1
        if line.endswith("\\"):
            line = line[:-1]
        result.append((start, line))
    return result


def parse_text(text: str) -> Tuple[List[Record], List[Unparsed]]:
    records: List[Record] = []
    unparsed: List[Unparsed] = []
    for number, line in logical_lines(text):
        try:
            check_characters(line)
            fields = split_fields(line)
            if fields:
                records.append(parse_record(fields, number))
        except ParseError as error:
            unparsed.append(Unparsed(number, show(" ".join(line.split())), str(error)))
    return records, unparsed
