# bounty-scope-guard

**Check every target against the programme scope before you send a single request.** An offline, dependency-free scope checker for bug bounty work: out-of-scope rules always win, anything unmatched is out, and every verdict names the rule that decided it.

[![tests](https://github.com/akshayaakkuz/bounty-scope-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/akshayaakkuz/bounty-scope-guard/actions/workflows/tests.yml)

## Why it matters

Testing an out-of-scope asset is the fastest way to lose a bounty, get banned from a programme, or cause real harm to a system nobody authorised you to touch. Recon output is long and messy, and checking it with `grep example.com` is wrong in both directions:

- it **lets through** `example.com.evil.test`, `notexample.com` and `https://example.com@evil.test/`;
- it **misses exclusions** written differently from the brief: `/public/../admin`, `/%61dmin`, `/admin;jsessionid=1`, or an excluded IP written as `[::ffff:203.0.113.7]`.

`scopeguard` normalises each target first, then applies the rules. Where URL parsers are known to disagree (backslashes, decimal or hex IPs, double encoding) it refuses to guess and marks the target out of scope.

It makes **no network requests** and resolves no DNS. It only reads two text files.

## Quickstart

```bash
git clone https://github.com/akshayaakkuz/bounty-scope-guard
cd bounty-scope-guard
python -m pip install -e ".[dev]"

scopeguard lint   examples/scope.txt                        # sanity-check the scope file
scopeguard check  examples/scope.txt examples/targets.txt   # IN/OUT with the reason
cat examples/targets.txt | scopeguard filter examples/scope.txt > in-scope.txt

python -m pytest -q
```

Written for Python 3.9+ and tested in CI on 3.11 and 3.13. Standard library only (pytest for the tests).

### Scope file

One rule per line: `in` or `out`, then `[scheme://] host [:port,port] [/path]`.

```text
in   *.example.com                   # subdomains at any depth, NOT example.com itself
in   example.com
in   https://app.example.net/api/*   # scheme and path restricted
in   shop.example.org:443,8443       # port restricted
in   203.0.113.0/24                  # CIDR (matches IP literals only)

out  blog.example.com
out  *.corp.example.com
out  example.com/admin               # /admin and everything beneath it
out  203.0.113.7
```

Matching rules:

1. A target that cannot be parsed unambiguously is **out** (`invalid`).
2. If any `out` rule matches, the target is **out** (`denied`), whatever the `in` rules say.
3. Otherwise, if any `in` rule matches, it is **in** (`allowed`).
4. Otherwise it is **out** (`no-match`).

A rule that names a scheme, port or path only matches targets where that part is known. `shop.example.org` on its own does not match `in shop.example.org:443,8443`, because the port is unknown.

### Commands

| Command | What it does |
| --- | --- |
| `scopeguard check SCOPE [TARGETS]` | Verdict per target. `--format table\|json\|csv\|md`, `--only in\|out`, `--fail-on-out` (exit 1 if anything is out, for scripts and CI). |
| `scopeguard filter SCOPE [TARGETS]` | Prints only in-scope targets, for piping recon output into the next tool. |
| `scopeguard lint SCOPE` | Flags `*`, whole-TLD wildcards, `in` rules cancelled by an identical `out`, duplicates, CIDRs with host bits set, private ranges and blocks larger than a /16. |

`TARGETS` defaults to stdin. Exit code 2 means the scope file has a syntax error (reported with its line number).

## Results

Output of `scopeguard check examples/scope.txt examples/targets.txt --format md` (excerpt; the full run is 26 targets: 7 in, 19 out):

| Verdict | Target | Why |
| --- | --- | --- |
| IN | `https://api.example.com/v1/users` | allowed by line 2: in *.example.com |
| IN | `a.b.c.example.com` | allowed by line 2: in *.example.com |
| IN | `EXAMPLE.COM.` | allowed by line 3: in example.com |
| OUT | `https://example.com/public/../admin` | denied by line 10: out example.com/admin |
| OUT | `https://example.com/%61dmin` | denied by line 10: out example.com/admin |
| OUT | `https://example.com/admin;jsessionid=1` | denied by line 10: out example.com/admin |
| OUT | `vpn.corp.example.com` | denied by line 9: out *.corp.example.com |
| OUT | `notexample.com` | no-match |
| OUT | `example.com.evil.test` | no-match |
| OUT | `https://example.com@evil.test/` | no-match |
| OUT | `https://evil.test\@example.com/` | invalid: backslash in target (parsers disagree on its meaning) |
| OUT | `https://app.example.net/api/../internal` | no-match |
| OUT | `shop.example.org:8080` | no-match |
| OUT | `http://[::ffff:203.0.113.7]/` | denied by line 11: out 203.0.113.7 |
| OUT | `http://2130706433/` | invalid: ambiguous numeric host (non-canonical IP notation) |
| OUT | `https://example.com/%2561dmin` | invalid: double-encoded path (servers disagree on how often to decode) |

Throughput, from `python benchmarks/bench.py` (100,000 synthetic targets, best of 3, single thread, Python 3.13 on a small Linux x86_64 cloud container; see [docs/benchmark.md](docs/benchmark.md)):

| Rules in scope file | Targets / s |
| ---: | ---: |
| 10 | 54,765 |
| 50 | 41,000 |
| 200 | 20,180 |

Rules are scanned linearly, so throughput falls as the scope file grows. This is fast enough for typical recon lists; the numbers are from one machine and will differ on yours.

Tests: 85 pytest cases covering target normalisation, rule matching, deny-wins precedence, linting and the CLI.

## Limitations

- **No DNS.** A hostname that resolves into an in-scope CIDR is not matched, and a CNAME from an in-scope name to a third-party host is not detected. Keeping the tool offline is deliberate, but it means IP-range scope applies to IP literals only.
- **It checks what you give it, not what your tools do.** Redirects, and requests your scanner generates on its own, are outside its view.
- **Paths are compared case-sensitively.** On case-insensitive servers `/ADMIN` and `/admin` are the same resource; write exclusions accordingly.
- **Strict by design.** Some legitimate targets are rejected as `invalid` (for example `127.1`, or a path that really does contain a literal `%41`). Review those by hand.
- **Plain-text scope only.** There is no importer for platform exports yet, so the programme brief has to be transcribed, and the result is only as correct as that transcription. Run `lint`, and when in doubt ask the programme.
- Wildcard patterns for internationalised names must be written in punycode.
- The scope file is not a legal document. The programme's own policy page is the authority.

## Next steps

- Import scope from platform CSV/JSON exports instead of transcribing it.
- An optional, explicit `--resolve` mode that checks resolved addresses against CIDR rules.
- Index exact hosts and suffixes so large scope files do not slow down linearly.
- `--explain` to show how a single target was normalised.

## Layout

```text
src/scopeguard/   targets.py (normalisation) · scope.py (rules, matching) · lint.py · cli.py
tests/            pytest suite
examples/         scope.txt and targets.txt used above
benchmarks/       bench.py, writes docs/benchmark.md
```

## License

MIT. See [LICENSE](LICENSE).
