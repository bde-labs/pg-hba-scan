import sys
from typing import BinaryIO, Callable, List, Optional, TextIO, Tuple

from pg_hba_scan.parse import Rule, parse_text
from pg_hba_scan.rules import CHECKS, analyze

INPUT_LIMIT = 1048576
RULE_LIMIT = 2000


class InputError(Exception):
    pass


def default_read(path: str, size: int) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(size)


def read_input(argument: str, stdin: BinaryIO, read_bytes: Optional[Callable[[str, int], bytes]]) -> str:
    try:
        if argument == "-":
            data = stdin.read(INPUT_LIMIT + 1)
        else:
            reader = read_bytes if read_bytes is not None else default_read
            data = reader(argument, INPUT_LIMIT + 1)
    except OSError:
        raise InputError("cannot read input")
    if len(data) > INPUT_LIMIT:
        raise InputError("input is too large")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("input is not UTF-8")


def scan_text(text: str) -> Tuple[str, int]:
    records, unparsed = parse_text(text)
    if unparsed:
        lines = ["unparsed line %d: %s (%s)" % (u.line, u.shown, u.reason) for u in unparsed]
        lines.append("summary: not checked, %d unparsed" % len(unparsed))
        return "".join(line + "\n" for line in lines), 2
    if sum(1 for record in records if isinstance(record, Rule)) > RULE_LIMIT:
        raise InputError("too many rules")
    findings = analyze(records)
    lines = ["%s line %d: %s (%s)" % (f.check, f.line, f.shown, f.note) for f in findings]
    count = sum(1 for f in findings if f.check in CHECKS)
    warnings = len(findings) - count
    lines.append("summary: %d findings, %d not-followed" % (count, warnings))
    return "".join(line + "\n" for line in lines), 1 if count else 0


def main(
    argv: List[str],
    stdin: BinaryIO,
    stdout: TextIO,
    stderr: TextIO,
    read_bytes: Optional[Callable[[str, int], bytes]] = None,
) -> int:
    if len(argv) != 1:
        stderr.write("error: expected one FILE argument (or - for stdin)\n")
        return 2
    argument = argv[0]
    if argument.startswith("-") and argument != "-":
        stderr.write("error: unknown option\n")
        return 2
    try:
        text = read_input(argument, stdin, read_bytes)
        output, code = scan_text(text)
    except InputError as error:
        stderr.write("error: %s\n" % error)
        return 2
    stdout.write(output)
    return code


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdin.buffer, sys.stdout, sys.stderr)
