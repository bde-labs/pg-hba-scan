# pg-hba-scan

Spot `trust` authentication, weak methods, wide-open addresses, and rules that can never match in a PostgreSQL `pg_hba.conf` file.

[![Checks](https://github.com/bde-labs/pg-hba-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/pg-hba-scan/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/pg-hba-scan pg-hba-scan FILE

# Or install the command
pipx install git+https://github.com/bde-labs/pg-hba-scan

# Or run from a clone
git clone https://github.com/bde-labs/pg-hba-scan.git && cd pg-hba-scan
python3 -B -m pg_hba_scan samples/clean.conf
bash check    # unit tests plus the sample runs
```

A clean sample (exit 0):

```console
$ python3 -B -m pg_hba_scan samples/clean.conf
summary: 0 findings, 0 not-followed
```

A sample with findings (exit 1):

```console
$ python3 -B -m pg_hba_scan samples/pgedge-trust.conf
trust-method line 3: local all all trust (loopback)
trust-method line 4: host all all 127.0.0.1/32 trust (loopback)
...
shadowed line 10: local all app_admin scram-sha-256 (covered by line 3)
...
summary: 10 findings, 0 not-followed
```

## Details

An offline teaching tool that checks the text of one PostgreSQL `pg_hba.conf` file. From this directory, run:

```sh
python3 -B -m pg_hba_scan samples/clean.conf
python3 -B -m pg_hba_scan - < pg_hba.conf
```

Pass a file path or `-` for standard input. It does not connect to a database or write files. It does not follow `include`, `include_if_exists`, `include_dir`, or `@` lists; these produce `not-followed` warnings. It cannot see `pg_ident.conf` or server settings such as `listen_addresses` and `unix_socket_permissions`. A clean result is not a security review.

The checks print findings in file order:

- `trust-method`: flags `trust`, with note `loopback` for `local`, `127.0.0.1/32`, `::1/128`, or `localhost` only; otherwise the note is `network`. For example, `127.0.0.0/8` is `network`.
- `weak-method`: flags `password` and `md5`, with the method as the note.
- `open-address`: flags an address of `all` or a zero-length network prefix unless the method is `scram-sha-256`, `cert`, `gss`, or `reject`. The note is `method <method>`.
- `shadowed`: reports the first earlier covering rule with note `covered by line <n>`. It uses only exact cover and deliberately under-reports: `samehost`, `samenet`, hostnames, `+group`, `/regex`, and `@` lists never cover; database `all` does not cover `replication`. Rules containing `@` lists are skipped for shadow analysis.

Any line outside the parser's allowlist is `unparsed` and stops all checks, because PostgreSQL refuses to load a file with an invalid line. Method options are not checked. Input is limited to 1 MiB of UTF-8 and 2,000 rules. Echoed lines are printable ASCII, cut at 100 characters. Exit status is 0 for no findings, 1 for findings, and 2 for unparsed lines, input errors, or bad arguments. Warnings do not affect the exit status.

All samples are synthetic, using private test ranges `10.0.0.0/8`, `192.0.2.0/24`, `2001:db8::/32`, loopback, `.test` names, and made-up roles. `pgedge-trust.conf` follows the six-line pattern described in the pgEdge advisory GHSA-vq9p-w6wv-cr25 (CVE-2026-125323); it was written for this project, not copied.

Prior art includes [postern](https://github.com/willibrandon/postern) and [hbactl](https://github.com/hrodrig/hbactl). This is a small teaching tool. No code was copied from postern, hbactl, pgEdge, or PostgreSQL.

Sources:

- [pgEdge advisory GHSA-vq9p-w6wv-cr25](https://github.com/advisories/GHSA-vq9p-w6wv-cr25)
- [PostgreSQL: The pg_hba.conf File](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
- [PostgreSQL: Password Authentication](https://www.postgresql.org/docs/current/auth-password.html)
- [PostgreSQL 19 release notes](https://www.postgresql.org/docs/19/release-19.html) (md5 login warnings)
- [PostgreSQL Docker image documentation](https://hub.docker.com/_/postgres) (`POSTGRES_HOST_AUTH_METHOD`)

## Contributing

Bug reports and false-positive or false-negative cases are welcome. Open an issue at https://github.com/bde-labs/pg-hba-scan/issues. For questions and ideas, use https://github.com/bde-labs/pg-hba-scan/discussions. Please use synthetic samples only.
