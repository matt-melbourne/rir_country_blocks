# rir_country_blocks

Single-file Python tool (`rir_country_blocks.py`, ~1500 lines) that builds per-country IPv4/IPv6 prefix lists and ASN lists from the RIRs' delegated-extended statistics, and renders them as plain text or router/firewall config (Cisco, Juniper, nftables, MikroTik, BIRD, JSON).

## Constraints

- Python 3.8+, **standard library only**. Don't add third-party dependencies or split into a package without asking.
- Everything lives in `rir_country_blocks.py`; keep it a single executable script.
- No test suite, linter or build step exists. Verify changes by running the script (e.g. `./rir_country_blocks.py -c GB`) and inspecting the output.

## Layout of the script

Roughly top to bottom:

- Fetch/cache: `http_get`, `download_verified` (SHA-256 checked), `fetch`, `read_cached`, `write_atomic`
- Parsing: `parse` (delegated-stats lines into networks)
- Renderers: one `r_<format>` function per output format (`r_ios_prefix_list`, `r_junos_filter`, `r_nftables`, `r_routeros`, `r_bird`, `r_json`, `r_custom`, ...), all with signature `(af, name, nets, o)`. A new format means a new renderer plus registering it where `--format` is validated and dispatched.
- Filtering and safety: `load_exclusions`, `subtract`, `change_stats` (the `--max-change` and `--max-data-age` guards)
- Output and state: `write_outputs`, `write_asn_list`, `write_summary`, `.state.json`, `RunLock`, `prune_outputs`
- `main()` holds all argparse options. Options are documented in the `--help` text and in GUIDE.md's option reference.

## Conventions

- Output files are written atomically (`write_atomic`/`write_text`). Keep it that way so cron runs never leave half-written lists.
- Renderers are modelled on `bgpq4` output. Keep naming and flags consistent with it where one exists.
- Safety checks (`--max-change`, `--max-data-age`, checksum verification) fail closed. Only `--force-update` overrides them.

## Docs

- `GUIDE.md` is the full user guide (flow diagram in `flow-diagram.png`). `README.md` is a short intro.
- When adding or changing a CLI option or output format, update `--help`, the option reference in GUIDE.md, and the relevant GUIDE.md section.

## Generated files (git-ignored, don't commit)

`country-blocks/` (output and `cache/`), `.cache/`, `.state.json`, `.lock`, `summary.json`, `summary.txt`. The script downloads from the RIRs at runtime, so running it needs network access (cached for 6h by default; use `-r` to refresh).
