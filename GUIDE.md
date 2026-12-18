# rir_country_blocks.py — user guide

## Overview

`rir_country_blocks.py` (version 1.5) builds per-country IPv4 and IPv6 prefix lists, and per-country ASN lists, from the Regional Internet Registries' delegated-extended statistics. It writes them as plain text or as router configuration for Cisco IOS/IOS-XE, IOS XR, NX-OS and Juniper Junos, plus Linux nftables, MikroTik RouterOS (experimental), BIRD and JSON.

By default it uses the combined NRO report, which merges all five RIRs and IANA and is published daily by the RIPE NCC. Every run records what it used and what it produced in a summary file. Safety checks stop it writing if the data looks wrong.

**Requirements:** Python 3.8 or later, standard library only. Outbound HTTPS to `ftp.ripe.net` (default), or to all five RIR FTP servers with `--rir`. bgpq4 is not required.

**What the country means:** the country code in RIR data is the country of the organisation holding the address space, not where the addresses are used. See Limitations.

![Flow diagram: sources, fetch with SHA-256 check, parse, build lists, then a safety-check decision. If the checks pass, the output is written; if not, the run stops with exit 4 and writes nothing, unless --force-update is given.](flow-diagram.png)

If a safety check fails, the run stops and the previous output stays in place; `--force-update` writes the new output anyway.

## Quick start

Running the script with no arguments prints the full help. These are the commonest runs:

```sh
# Plain prefix lists and ASN lists for Germany and France
./rir_country_blocks.py -c DE,FR

# Every country
./rir_country_blocks.py --all

# Juniper firewall filters and Cisco ACLs for Germany
./rir_country_blocks.py -c DE -f junos-filter,ios-acl

# BGP route filters that also match more-specific announcements
./rir_country_blocks.py -c DE -f ios-prefix-list,junos-route-filter-list -R 32,128

# One combined Cisco ACL for several countries, minus your own space,
# with versioned names so it can be swapped safely
./rir_country_blocks.py -g BLOCKED=CN,RU,KP -f ios-acl --versioned \
    -x @our-space.txt \
    --bind-v4 'interface Gi0/0/0\n ip access-group {name} in'
```

Output goes to `./country-blocks/` unless you give `-o`. Read `country-blocks/summary.txt` after each run.

## Data sources and caching

The default source is the NRO combined report (about 55 MB, rebuilt once a day), checked against its published SHA-256. `--rir` uses the five RIR files instead, without checksum verification.

| Source | URL | Verified |
| --- | --- | --- |
| NRO combined report (default) | `https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats` | SHA-256 from `.sha256` |
| ARIN (`--rir`) | `https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest` | no |
| RIPE NCC (`--rir`) | `https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest` | no |
| APNIC (`--rir`) | `https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest` | no |
| LACNIC (`--rir`) | `https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest` | no |
| AFRINIC (`--rir`) | `https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest` | no |

You can also pass URLs or local files as arguments. Naming the NRO URL explicitly still gets the checksum check.

**AS names** for `<cc>.asn-names.csv` come from a second download, `https://ftp.ripe.net/ripe/asnames/asn.txt` (about 6 MB, refreshed several times a day). It is cached with the same `--max-age` and `--refresh` rules but has no published checksum. It is optional: if it can't be downloaded and there's no cached copy, the run still succeeds, writes no names file and records a warning in the summary. `--no-asn-names` skips it altogether.

**Checksum handling (NRO):**

- The `.sha256` file is fetched first, then the data. On a mismatch the checksum is fetched once more, in case a new daily build was published between the two requests; a second mismatch rejects the download.
- The verified hash is cached next to the data and re-checked every time the cached copy is used. A cached copy that no longer matches is downloaded again.

**Cache:**

- Downloads are kept in `OUTDIR/cache/` (or `--cache-dir`) and reused for `--max-age` hours (default 6). The NRO report only changes once a day, so `--max-age 24` is reasonable for it.
- `--refresh` downloads again regardless of age. If that download fails, the script falls back to the cached copy, as long as it passes its checksum.
- Files are written to a temporary name and renamed into place, so an interrupted run never leaves a truncated cache file. A download shorter than the server's stated length is rejected.
- The summary's `obtained` field records whether each source was downloaded, read from cache, or used as a fallback after a failed download.

## Choosing what to build

Each run builds one or more lists: individual countries, groups of countries, or both. At least one of `-c`, `--all` or `-g` is required.

| Option | Builds | Example |
| --- | --- | --- |
| `-c CC[,CC...]` | One list per country (ISO 3166 two-letter codes) | `-c DE,FR` |
| `-a`, `--all` | One list per country in the data (239 in December 2026) | `--all` |
| `-g NAME=CC,CC,...` | One combined list from several countries; repeatable; usable on its own or with `-c`/`--all` | `-g EMBARGO=CU,IR,KP,SY` |

- **Group names** are 3–32 letters, digits, `_` or `-`, so they can't clash with a country code. A group's files are named after it in lower case, e.g. `embargo.v4.txt`.
- **Missing countries:** a requested country, or group member, with no records produces a warning. Groups list their missing members in the summary.
- **Only usable records are kept:** entries with status `allocated` or `assigned`. Available and reserved space, and the placeholder code `ZZ`, are ignored.

### Exclusions

`-x` / `--exclude` removes prefixes from every list, after countries are merged into groups. Use it for your own address space, upstreams, partners or monitoring services, so a deny list can never cut them off.

```sh
-x 192.0.2.0/24,2001:db8::/32      # inline, comma-separated, repeatable
-x @our-space.txt                  # from a file: one prefix per line, # comments allowed
```

- **Larger blocks are split** around an excluded range, so only the excluded addresses are removed.
- **The summary records** the excluded prefixes and how many addresses each list lost to them.
- **Exclusions don't affect the ASN lists.**

## Output formats

Every format is written with IPv4 and IPv6 in separate files. Choose formats with `-f`, separated by commas (default `plain`).

- **plain** goes to `OUTDIR/<cc>.v4.txt` and `OUTDIR/<cc>.v6.txt`, one prefix per line.
- **Every other format** goes to `OUTDIR/<format>/<cc>.v4.<ext>` and `.v6.<ext>`, and each file starts with a comment giving the prefix count, the time and the source.
- **All lists are merged** (adjacent prefixes combined) and sorted.

| Format | Produces | Equivalent bgpq4 output | `-R` applies |
| --- | --- | --- | --- |
| `plain` | One prefix per line | — | no |
| `ios-prefix-list` | Cisco IOS/IOS-XE/NX-OS `ip prefix-list` | default | yes |
| `iosxr-prefix-set` | IOS XR `prefix-set` | `-X` | yes |
| `ios-acl` | IOS/IOS-XE extended packet-filter ACL (wildcard masks) | none | no |
| `iosxr-acl` | IOS XR packet-filter ACL, sequence-numbered | none | no |
| `nxos-acl` | NX-OS packet-filter ACL | none | no |
| `junos-prefix-list` | Juniper `prefix-list` | `-J` | no |
| `junos-route-filter-list` | Juniper `route-filter-list` | `-Jz` | yes |
| `junos-filter` | Juniper prefix-list plus a firewall filter that uses it, with a counter | none | no |
| `nftables` | Linux nftables table with a set and a filter chain, reloaded atomically | none | no |
| `routeros` | Experimental: MikroTik RouterOS v7 firewall address list, plus a one-time setup file for the firewall rule | none (bgpq4 `-K7` covers BGP route filters) | no |
| `bird` | BIRD `define` prefix set (names use `_` instead of `-`) | `-b` | yes |
| `json` | `{name: [{prefix, exact, less-equal}]}` | `-j` | yes |
| `custom` | One line per prefix from a `-F` template | `-F` | no |

The `ios-prefix-list`, `iosxr-prefix-set`, `junos-prefix-list` and `junos-route-filter-list` output matches bgpq4 1.12 line for line on the same prefixes, with and without `-R`. The packet-filter formats are not bgpq4 output: bgpq4's Cisco `-E` lines are for BGP distribute-lists and would match almost nothing on an interface.

### Names

`-l` / `--name` is a template for list and ACL names. The default `CC-{CC}-{AF}` gives `CC-DE-V4` and `CC-DE-V6`.

- `{CC}` / `{cc}` is the country or group name in upper or lower case.
- `{AF}` / `{af}` is `V4`/`V6` or `v4`/`v6`.
- The result may contain only letters, digits and `_ . : -`.

### Route-filter options

`-R V4,V6` (as bgpq4 `-R`) also matches more-specific announcements up to that length. Cisco output gets `le N`, Junos route-filter-lists `upto /N`, BIRD `{len,N}`. Use `-R 32,128` to match anything inside each block, or `-` for a family that should stay exact (`-R 24,-`). Without `-R`, a route filter only matches the exact merged blocks, which real announcements often aren't.

### Packet-filter options

| Option | Default | Effect |
| --- | --- | --- |
| `--acl-action deny\|permit` | `deny` | Action on matching entries; Junos uses `discard` / `accept` |
| `--acl-match src\|dst` | `src` | Match the source or the destination address |
| `--no-catchall` | off | Drop the final `permit any` (Junos: `term default then accept`) that follows deny entries |

With `deny`, every ACL and filter ends with a catch-all permit, so applying it doesn't block all other traffic through the implicit deny. With `permit` there is no catch-all, so the list is an allow-list and the implicit deny blocks everything else.

### Custom template

`-f custom -F TEMPLATE` writes one line per prefix. Placeholders: `%n` network, `%l` length, `%m` netmask, `%i` wildcard mask (for IPv6, `%m` and `%i` give the length), `%N` list name, `%c` country or group, `%%` a literal `%`. `\n` and `\t` are expanded.

```sh
./rir_country_blocks.py -c DE -f custom -F ' deny ip %n %i any\n'
```

### Countries with no IPv6

- **Cisco prefix-lists and ACLs** still get a v6 file: a `deny ::/0` prefix-list (as bgpq4 does) or an ACL with only the catch-all.
- **Juniper, IOS XR prefix-set and BIRD** skip the v6 file, because an empty list would be rejected or behave unpredictably.
- **Leftovers are removed:** a file left over from an earlier run is deleted rather than kept.

### nftables (Linux)

`-f nftables` writes one self-contained table per address family, `<cc>.v4.nft` (family `ip`) and `<cc>.v6.nft` (family `ip6`). Each holds an interval set named `prefixes` and a filter chain that uses it. Load a file with `nft -f`.

```
table ip CC-DE-V4
delete table ip CC-DE-V4
table ip CC-DE-V4 {
    set prefixes {
        type ipv4_addr; flags interval; auto-merge;
        elements = {
            2.28.0.0/14,
            ...
        }
    }
    chain input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @prefixes counter drop
    }
}
```

- **Reloads are atomic.** `nft -f` applies a whole file as one transaction, and the first three lines create, delete and recreate the table. Loading a new file replaces the old table and its prefixes in one step, with no moment where the filter is missing or half-filled. `--versioned` isn't needed.
- **`--nft-hook`** chooses what is filtered: `input` (traffic to this host, the default), `forward` (traffic routed through it) or `both`.
- **`--acl-action deny`** drops matching traffic. **`permit`** turns the set into an allow-list: everything *not* in the set is dropped, including your own management access unless it falls within the list, so add exceptions first.
- **`--acl-match`** chooses source (`saddr`, default) or destination (`daddr`) addresses.
- **Other rules are unaffected.** The chain's policy is `accept`, so it only drops what it matches. `--no-catchall` doesn't apply to this format.
- **Prefix counts in the kernel can be lower.** `auto-merge` joins adjacent blocks into ranges, so the kernel shows fewer elements than the file has prefixes (Germany IPv4: 8,741 prefixes, 7,552 elements) while covering exactly the same addresses.
- **A country with no IPv6 still gets a v6 file** with an empty set. With `deny` it drops nothing; with `permit` it drops all IPv6.

Tested with nftables 1.0.9: every option combination passes `nft -c`, and loading and reloading Germany's full lists takes under 0.1 seconds per file.

### MikroTik RouterOS (experimental)

**Experimental:** this format is written from MikroTik's RouterOS v7 documentation and has not yet been tested on a router. The tool prints a note when it is used (unless `-q`), and every generated `.rsc` file starts with a comment saying so. Test on a lab or non-critical device before relying on it.

`-f routeros` writes RouterOS v7 import files for firewall address lists (`/ip firewall address-list` and `/ipv6 firewall address-list`), written for routers such as the RB5009. Import a file with `/import file-name=<file>`, after uploading it or fetching it with `/tool fetch`.

| File | Purpose | When to import |
| --- | --- | --- |
| `<cc>.v4.rsc` | The address list | Every update |
| `<cc>.v4.setup.rsc` | Creates the firewall rule(s) that use the list, tagged with the list's base name as their comment | Once, after the first list import (does nothing if the rule exists) |
| `<cc>.v4.activate.rsc` | Points the rule(s) at the new version (`--versioned` only) | After each list import |
| `<cc>.v4.cleanup.rsc` | Removes superseded versions, skipping any list a rule still uses (`--versioned` only) | After activate |

**Rules created by the setup file:**

- **`deny` (default):** one rule in the raw table's `prerouting` chain, e.g. `action=drop src-address-list=CC-DE-V4 in-interface-list=WAN`. Raw runs before connection tracking, so blocked traffic costs the least CPU.
- **`permit` (allow-list):** filter rules dropping *new* connections from addresses not in the list, in the `input` and `forward` chains (just `forward` with `--acl-match dst`). Replies to your own outbound traffic still get through. They are placed at the top of the filter table, ahead of the default "drop all not coming from LAN" rule; check the order after setup.
- **`--routeros-wan LIST`** (default `WAN`, the interface list in MikroTik's default configuration) limits the rules to WAN traffic; `none` removes that condition.

**Updating without a gap:**

- **Without `--versioned`,** each list file removes the old entries and adds the new ones, so the list is briefly empty while it loads, as with Cisco delete-and-rebuild.
- **With `--versioned`,** each update loads a new list such as `CC-DE-V4-225ba0df` alongside the current one, then activate switches the rule over in one command, and cleanup removes the old list.
- **Safeguards in the versioned files:**
  - A list file stops without changes if its version is already in use.
  - A list file clears a partial earlier load of the same version before loading.
  - An activate file refuses to switch to a version that isn't loaded.
  - A cleanup file never removes a list that a raw or filter rule still references.

**Static or RAM-only entries:** entries are normally static, saved to the router's storage and kept across reboots (about 12,000 entries rewritten per update for Germany, fine daily). `--routeros-dynamic` adds `dynamic=yes`. Those entries live in RAM only, cause no storage writes and stay out of `/export`, but a reboot clears them: there is no blocking until the next import, so pair it with a startup scheduler job that reloads the lists.

**Size:** Germany is 8,741 IPv4 and 3,102 IPv6 entries, about 440 KB and 160 KB of `.rsc`. RouterOS handles address lists of several hundred thousand entries, but large lists are slow to browse in WinBox.

**Not yet tested on a router.** The files follow MikroTik's RouterOS v7 documentation, but RouterOS can't run in the environment where the script was built. Test on the RB5009 with a small country first, and check the rule order and the `find where ... or ...` expressions in the versioned files.

## Safe replacement on Cisco and MikroTik (`--versioned`)

`--versioned` gives each Cisco list a name derived from its contents, so a new list is loaded alongside the old one and swapped in, never deleted and rebuilt in place.

**The problem it solves:** the default Cisco output, like bgpq4's, removes a list and then recreates it. On IOS, an interface whose ACL is missing or half-loaded is unfiltered, and with thousands of entries that window isn't instant. Juniper doesn't have this problem: `load replace` followed by `commit` is applied all at once, so Juniper formats always keep fixed names.

**How names are built:** the name from `--name` gets an eight-character hash of the list's prefixes appended, e.g. `CC-DE-V4-225ba0df`.

- **Unchanged data keeps the same name.** Reloading the file then changes nothing on the router.
- **Versioned files have no `no ...` line,** so loading one can never remove a list that is in use.
- **Applies to** `ios-prefix-list`, `iosxr-prefix-set`, `ios-acl`, `iosxr-acl`, `nxos-acl` and `routeros`. MikroTik gets its own built-in activate and cleanup files (see MikroTik RouterOS under Output formats).

**Files for each list, in the order to apply them:**

1. `<cc>.v4.conf` creates the new version alongside the current one.
2. `<cc>.v4.activate.conf` switches interfaces or policies to the new version. It's only written if you give `--bind-v4` / `--bind-v6`.
3. `<cc>.v4.cleanup.conf` removes up to five superseded versions. Apply it only after everything has switched over: on IOS, removing an ACL that is still applied leaves the interface unfiltered.

**The bind template** is your own configuration with `{name}` for the new list (and optionally `{old}` for the previous one). `\n` starts a new line.

```sh
--bind-v4 'interface GigabitEthernet0/0/0\n ip access-group {name} in'
--bind-v6 'interface GigabitEthernet0/0/0\n ipv6 traffic-filter {name} in'
```

**Version tracking:**

- Current and previous names are kept in `.state.json`, and the summary's `new_version` field says whether each list changed this run.
- If a list returns to an earlier version, that version is taken off the cleanup list, so cleanup never removes the list now in use.

## Safety checks

Before writing anything, the script checks the new lists and the source data. If any check fails, it writes nothing (no lists, state or summary) and exits with code 4.

| Check | Option (default) | Fails when |
| --- | --- | --- |
| Size of change | `--max-change PCT` (25) | A list's addresses changed by more than PCT% since the last successful run |
| Data age | `--max-data-age DAYS` (3) | A source's data, dated from its header, is older than DAYS |
| Vanished country | always on | A requested country has no records now but had prefixes last run |

Set `--max-change` or `--max-data-age` to `off` to disable that check.

### How the change is measured

Each list is checked on its own, per country or group and per address family, against the version saved by the last successful run in `.state.json`. The comparison is after exclusions, and counts addresses rather than prefixes, because merging and splitting change prefix counts without changing coverage.

```latex
\text{change \%} = \frac{\text{addresses added} + \text{addresses removed}}{\text{addresses in the previous list}} \times 100
```

For example, if DE IPv4 was two /24s (512 addresses):

- adding a third /24 is a 50% change;
- swapping one /24 for a different /24 is 100%, because a move counts as both an addition and a removal;
- losing the whole list is 100%.

**Special cases:**

- **New lists aren't checked.** A list with no previous run (a new country or group, or a first IPv6 block) is shown as `new`.
- **The baseline only moves when output is written.** A blocked run keeps comparing against the last good lists.
- **Your settings count too.** Changing `--exclude` or a group's members changes the lists and can trigger the check.
- **Small lists are sensitive.** On `--all` runs, a small country gaining one block can exceed 25% on an ordinary day. Raise the limit for those runs if this gets in the way.

### Overriding

`--force-update` (alias `--force`) writes the output despite failed checks. The summary marks the run `forced` and lists each overridden check, and the new lists become the baseline for the next run.

`--force-update` doesn't download anything; `--refresh` does. Use both to fetch new data and accept it whatever the checks say.

## ASN lists, summary and state

Every successful run also writes an ASN list and an AS-name list per country or group, a summary of the run, and a state file used by the next run.

| File | Contents |
| --- | --- |
| `<cc>.asn.txt` | ASNs registered to the country or group, one per line, sorted, ranges expanded (Germany: 3,278; US: 32,388 in December 2026) |
| `<cc>.asn-names.csv` | The same ASNs with their names: columns `asn,name,country`, where `country` is the holder's country (useful for groups) |
| `summary.txt` | A readable report: sources, data dates, exclusions, a table of every list, warnings, overrides, and the files written and removed, grouped by folder |
| `summary.json` | The same information for scripts and monitoring |
| `.state.json` | Each list's prefixes and its current and retired versioned names; the baseline for the change check (about 5 MB with `--all`) |

**summary.json fields:**

- `status`: `ok`, or `forced` when a check was overridden.
- `sources[]`: URL or path, how it was obtained, size, SHA-256, registry, serial, record count, data date and age in days. The AS-names download is recorded separately, in asn_names_source.
- `options`, `exclusions`, `warnings`, `overridden`.
- `files_written` (the count), `files` (every file written this run, as paths relative to the output folder, including the state and summary files) and `files_removed` (files left by earlier runs that this run deleted because they no longer apply). With --prune, files_pruned lists the files it deleted. Downloads in the cache aren't listed.
- `lists.<name>`: kind (country or group), members, ASN count, number of those ASNs with a name (asns_named), and per address family:
  - prefix count and address count (IPv6 also as a number of /48s);
  - addresses removed by exclusions;
  - change since the last run (added, removed, percentage);
  - the list name used in each format;
  - `new_version`, with `--versioned`.

IPv6 address counts are written as strings in the JSON, because they exceed the integer range many JSON readers handle.

**Using the ASN lists:** each list covers ASNs *registered* to the country. It says nothing about which prefixes those ASNs announce. For per-ASN prefix filters, give the ASNs to bgpq4 (see Limitations).

**AS names:** the names come from the RIPE NCC's `asn.txt`, which covers every RIR. In tests it named all of Germany's and the US's ASNs. The name field is usually "AS-NAME - Organisation" (e.g. `ATT-INTERNET4 - AT&T Enterprises, LLC`), but many RIPE entries have no separator (`DTAG Deutsche Telekom AG`), so the handle and organisation can't be split reliably. An ASN the file doesn't know gets an empty name. Names are fields in a CSV file, quoted where they contain commas, so read the file with a CSV parser. Keep feeding bgpq4 from `<cc>.asn.txt`, which stays bare numbers.

Each output folder has its own state, so separate `-o` folders don't affect each other's change checks or versions. Deleting `.state.json` resets the baseline: the next run treats every list as new.

## Automation

The script is built to run unattended. Use the exit code to decide whether to deploy, and leave deployment to Ansible, Nornir or Junos PyEZ/NETCONF.

| Exit code | Meaning | Output written? |
| --- | --- | --- |
| 0 | Success (including a run forced past failed checks) | yes |
| 1 | Usage error, or no arguments (help printed) | no |
| 2 | No matching records for anything requested | no |
| 3 | No source could be fetched | no |
| 4 | A safety check failed | no |
| 5 | Another run is using the same output folder | no |

A cron job that rebuilds once a day, after the NRO report is published:

```sh
# /etc/cron.d/country-blocks
30 23 * * *  netops  /opt/blocks/rir_country_blocks.py -q --max-age 24 \
    -o /var/lib/country-blocks -g BLOCKED=CN,RU,KP -x @/etc/blocks/our-space.txt \
    -f ios-acl,junos-filter --versioned \
  && /opt/blocks/deploy.sh || logger -t country-blocks "build failed: exit $?"
```

**Recommended practice:**

- **Use `-q`** so progress output doesn't fill the cron mail; warnings still go to stderr.
- **Deploy only on exit code 0.** When `summary.json` shows `new_version` as false for a list, there's nothing to push for it.
- **Treat exit code 4 as a human decision.** Read the reasons on stderr, then rerun with `--force-update` if the change is genuine.
- **Before the first deployment,** test each router format on a lab device running the same software version. The ACL and filter formats have not been tested on real routers.

### One run at a time

Each run locks its output folder (`OUTDIR/.lock`) before it downloads or writes anything, so two runs can't interleave writes to the cache, `.state.json` or the lists.

- **A second run exits with code 5** and says which process holds the lock. `--lock-wait SECONDS` makes it wait that long instead.
- **The lock is released when the process ends,** however it ends, so a crashed run never leaves the folder locked.
- **Each output folder has its own lock.** Runs with different `-o` folders don't block each other. If they share a `--cache-dir`, that's still safe, because cache files are replaced in a single step.

### Pruning old output (`--prune`)

By default, files from countries, groups or formats you no longer request stay in the output folder. A deploy script that loads everything in a folder could still pick them up. `--prune` deletes them at the end of a successful run.

A file is pruned only if all of these are true:

- it sits directly in the output folder or in a format folder (`ios-acl/`, `routeros/` and so on);
- its name matches something the script writes, e.g. `fr.v4.txt`, `fr.asn-names.csv`, `routeros/fr.v4.setup.rsc`, or an old combined `de.conf`;
- this run didn't write it.

**Never pruned:** the cache (wherever `--cache-dir` points), `.state.json`, the summary files, the lock file, other folders, and any file whose name the script doesn't produce, such as an exclude list or notes kept in the output folder. Format folders left empty are removed.

**Staying inside the output folder:**

- **Links are never followed.** A format folder that is a symbolic link is skipped, even if it points inside the output folder, and so is any link to a file. Every deleted path must resolve to a location inside the output folder.
- **First run in a folder:** `--prune` does nothing in a folder with no `.state.json` from an earlier run. The run succeeds with a warning, and pruning works from the next run. This guards against pointing `-o` at the wrong place, such as your home folder.
- **Use a dedicated output folder.** Once the script has used a folder, any file there named exactly like its output (for example a hand-made `fr.v4.txt`) is treated as output and can be pruned.

**Effect on state and change checks:**

- Pruned countries and groups are also dropped from `.state.json`, so one added back later is treated as new rather than compared with an old baseline.
- A run stopped by a safety check prunes nothing.
- `summary.json` lists the deleted files under `files_pruned`, and `summary.txt` shows them by folder.

**Router side:** pruning only affects files. Lists already loaded on routers stay there until you remove them. Pruning a `routeros` or versioned Cisco list also deletes its cleanup file, so remove old versions on the router before you narrow the run.

## Option reference

| Option | Default | Description |
| --- | --- | --- |
| `-c`, `--countries CC[,CC...]` | — | Countries to build, one list each |
| `-a`, `--all` | off | Build every country in the data (not with `-c`) |
| `-g`, `--group NAME=CC,CC,...` | — | One combined list from several countries; repeatable |
| `sources ...` | NRO report | URLs or local files to use instead of the defaults |
| `--rir` | off | Use the five RIR files instead of the NRO report |
| `-o`, `--outdir DIR` | `country-blocks` | Output folder; also holds the cache, state and summary |
| `--cache-dir DIR` | `OUTDIR/cache` | Where downloaded files are kept |
| `--max-age HOURS` | 6 | Download again when the cached copy is older than this |
| `-r`, `--refresh` | off | Download again regardless of cache age |
| `-q`, `--quiet` | off | No progress output |
| `--prune` | off | After a successful run, delete script-made output files this run didn't write |
| `--lock-wait SECONDS` | 0 | Wait this long for another run using the same output folder (0 = exit at once with code 5) |
| `--no-asn-names` | off | Don't download AS names or write `<cc>.asn-names.csv` |
| `-x`, `--exclude PFX[,PFX]\|@FILE` | — | Prefixes never to include; repeatable |
| `--max-change PCT\|off` | 25 | Stop if any list changes by more than PCT% of its addresses |
| `--max-data-age DAYS\|off` | 3 | Stop if any source's data is older than DAYS |
| `--force-update`, `--force` | off | Write output even if a safety check fails |
| `-f`, `--format FMT[,FMT...]` | `plain` | Output formats (see Output formats) |
| `-l`, `--name TEMPLATE` | `CC-{CC}-{AF}` | List, ACL, nftables table and RouterOS address-list name template |
| `-R`, `--max-length V4,V6` | exact | Also match more-specifics up to this length (route-filter formats) |
| `-F`, `--custom-format TEMPLATE` | — | Line template for `-f custom` |
| `--acl-action deny\|permit` | `deny` | Action for ACL, filter, nftables and RouterOS entries |
| `--acl-match src\|dst` | `src` | Match source or destination address |
| `--no-catchall` | off | No final `permit any` after deny entries |
| `--nft-hook input\|forward\|both` | `input` | nftables: filter traffic to this host, routed through it, or both |
| `--routeros-wan LIST\|none` | `WAN` | RouterOS: interface list the firewall rules are limited to |
| `--routeros-dynamic` | off | RouterOS: RAM-only list entries (`dynamic=yes`), cleared by a reboot |
| `--versioned` | off | Content-hashed Cisco and RouterOS list names with activate and cleanup files |
| `--bind-v4 TEMPLATE` | — | Cisco: config that applies an IPv4 list; `{name}`, `{old}`, `\n` (needs `--versioned`) |
| `--bind-v6 TEMPLATE` | — | The same for IPv6 lists |

## Limitations and related tools

The lists show who *holds* address space, by the holder's registered country. They don't show where addresses are used or which network announces them.

- **Registration, not location.** A German company can use its block in Singapore, and clouds, CDNs and VPNs make this common. For where a user actually is, use a geolocation database (MaxMind GeoLite2, IP2Location), which will often disagree with RIR data.
- **Not every code is a country.** Codes such as `EU` and `AP` stand for whole regions.
- **Router capacity.** Data-plane filters are usually stored entry by entry in TCAM. Germany alone is about 8,700 IPv4 and 3,100 IPv6 entries, and the US about 30,000 and 11,000. Check your platform's limits before deploying several countries.
- **Router formats are untested on devices.** The prefix-list formats match bgpq4's output; the ACL and filter formats follow vendor syntax but should be tested in a lab first.
- **RIR files aren't verified.** With `--rir` there is no checksum check: each RIR publishes MD5 checksums in its own format.

### Related tools

| Need | Tool |
| --- | --- |
| Prefixes an ASN or AS-SET may announce (per-peer and per-customer filters) | bgpq4, from IRR route objects; restrict sources, e.g. `-S RIPE,ARIN,APNIC,AFRINIC,LACNIC` |
| Checking which AS may originate a prefix | RPKI validators such as rpki-client or Routinator |
| What is actually announced | BGP looking glasses, RIPEstat, bgp.tools |
| Where an address is used | A geolocation database |

The ASN lists can be passed to bgpq4 directly, but a whole country means thousands of IRR queries:

```sh
bgpq4 -S RIPE -Jl de-asn-prefixes $(sed 's/^/AS/' country-blocks/de.asn.txt)
```

### Possible improvements

- **Conditional downloads.** All six servers support `ETag` / `If-Modified-Since` and answer `304 Not Modified`. ARIN only does so over HTTP/1.1, which Python's built-in HTTP client uses. Asking before downloading would let `--max-age` drop to about an hour at almost no cost.
- **Gentler change checks:** checking only removals, which are the dangerous direction for deny lists, and skipping very small lists.
- **More platforms:** ipset for older iptables-based Linux hosts, plus Arista EOS and Nokia SR OS.
- **A config file,** and a lock against two runs at once.
