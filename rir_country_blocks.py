#!/usr/bin/env python3
"""Build per-country IPv4/IPv6 CIDR lists from RIR delegated-extended stats.

By default the combined NRO report (all five RIRs plus IANA, cross-checked
and published daily by the RIPE NCC) is used, and its SHA-256 checksum is
verified. Use --rir to read the five RIR-specific files instead.

Lists can be written as plain text or as router configuration (-f): Cisco
IOS/IOS-XE/IOS XR/NX-OS prefix-lists and ACLs, Juniper prefix-lists,
route-filter-lists and firewall filters, BIRD and JSON. The route-filter
formats follow bgpq4's output, so they can replace bgpq4-generated lists.
"""
import argparse, bisect, csv, hashlib, ipaddress, json, os, re, sys, time, urllib.parse, urllib.request
from datetime import datetime, timezone
from collections import defaultdict

NRO_URL = "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats"
NRO_HASH_URL = NRO_URL + ".sha256"

# AS names for every RIR, compiled by the RIPE NCC and refreshed several times a
# day. One line per ASN: "<asn> <name>, <CC>". The name is usually
# "AS-NAME - Organisation", but not always (RIPE entries often have no " - ").
ASN_NAMES_URL = "https://ftp.ripe.net/ripe/asnames/asn.txt"

RIR_URLS = [
    "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
    "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
    "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
]

USER_AGENT = "rir-country-blocks/1.5"


class Progress:
    """Minimal progress display on stderr. Redraws in place on a terminal,
    prints occasional plain lines otherwise (e.g. when piped or in cron)."""

    def __init__(self, quiet=False):
        self.quiet = quiet
        self.tty = sys.stderr.isatty()
        self._last = 0.0

    def update(self, msg, force=False):
        if self.quiet:
            return
        now = time.monotonic()
        if not force and now - self._last < (0.1 if self.tty else 5.0):
            return
        self._last = now
        if self.tty:
            sys.stderr.write("\r\033[K" + msg)
        else:
            sys.stderr.write(msg + "\n")
        sys.stderr.flush()

    def done(self, msg):
        if self.quiet:
            return
        sys.stderr.write(("\r\033[K" if self.tty else "") + msg + "\n")
        sys.stderr.flush()
        self._last = 0.0


class ChecksumError(Exception):
    pass


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def age_text(seconds):
    h, rem = divmod(int(seconds), 3600)
    return f"{h}h{rem // 60:02d}m"


def sha256_of(data):
    return hashlib.sha256(data).hexdigest()


def parse_sha256(text):
    """Pull the hex digest out of a checksum file. Accepts both the
    'HEX  filename' (coreutils) and 'SHA256 (filename) = HEX' (BSD) styles."""
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text)
    if not m:
        raise ChecksumError(f"no SHA-256 digest found in checksum file: {text[:80]!r}")
    return m.group(1).lower()


def cache_path(cache_dir, url):
    """Cache file name: the URL's last path component, prefixed with the host
    so files from different servers can never collide."""
    parts = urllib.parse.urlsplit(url)
    name = os.path.basename(parts.path) or "index"
    return os.path.join(cache_dir, f"{parts.hostname or 'unknown'}_{name}")


def write_atomic(path, data):
    """Write via a temp file + rename so an interrupted run never leaves a
    truncated file behind."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def http_get(url, label, prog, show_progress=True):
    """Download a URL into memory, with a progress bar for large files."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r:
        total = int(r.headers.get("Content-Length") or 0)
        chunks, got = [], 0
        while True:
            chunk = r.read(64 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
            if not show_progress:
                continue
            if total:
                pct = got * 100 // total
                bar = "#" * (pct // 4) + "-" * (25 - pct // 4)
                prog.update(f"{label} downloading [{bar}] {pct:3d}% {human(got)}/{human(total)}")
            else:
                prog.update(f"{label} downloading {human(got)}")
    if total and got != total:
        raise IOError(f"incomplete download of {url}: got {got} of {total} bytes")
    return b"".join(chunks)


def download_verified(url, hash_url, label, prog):
    """Download url and check it against the SHA-256 published at hash_url.

    The checksum is fetched first. If the data doesn't match, the checksum is
    fetched once more before giving up: the publisher may have swapped in a
    new daily build between the two requests."""
    expected = parse_sha256(http_get(hash_url, label, prog, False).decode("ascii", "replace"))
    data = http_get(url, label, prog)
    actual = sha256_of(data)
    if actual != expected:
        prog.done(f"{label} checksum mismatch, re-checking published checksum")
        expected = parse_sha256(http_get(hash_url, label, prog, False).decode("ascii", "replace"))
        if actual != expected:
            raise ChecksumError(f"SHA-256 mismatch for {url}: expected {expected}, got {actual}")
    prog.done(f"{label} downloaded {human(len(data))}, SHA-256 verified ({actual[:16]}…)")
    return data, actual


def read_cached(cpath, verify):
    """Return cached bytes, or None if a verified source's cached copy no
    longer matches the checksum saved next to it (corrupted or edited)."""
    with open(cpath, "rb") as f:
        data = f.read()
    if verify:
        try:
            with open(cpath + ".sha256", encoding="ascii") as f:
                if parse_sha256(f.read()) != sha256_of(data):
                    return None
        except (OSError, ChecksumError):
            return None
    return data


def fetch(src, hash_url, label, prog, cache_dir, max_age_h, refresh):
    """Return (data bytes, how it was obtained). Local files are read
    directly; URLs are served from the cache when it's fresh, otherwise
    downloaded and cached. If hash_url is given, downloads (and cached
    copies) are SHA-256 checked."""
    if not src.startswith(("http://", "https://")):
        with open(src, "rb") as f:
            data = f.read()
        prog.done(f"{label} read {human(len(data))} from {src}")
        return data, "local file"

    verify = hash_url is not None
    cpath = cache_path(cache_dir, src)
    age = time.time() - os.path.getmtime(cpath) if os.path.exists(cpath) else None

    why = None
    if age is None:
        why = "not cached"
    elif refresh:
        why = "refresh requested"
    elif age >= max_age_h * 3600:
        why = f"cache is {age_text(age)} old (limit {max_age_h:g}h)"
    else:
        data = read_cached(cpath, verify)
        if data is None:
            why = "cached copy failed its checksum"
        else:
            note = ", checksum OK" if verify else ""
            prog.done(f"{label} using cached copy ({age_text(age)} old, "
                      f"{human(len(data))}{note}): {cpath}")
            return data, f"cache ({age_text(age)} old)"

    prog.done(f"{label} downloading {src}: {why}")
    try:
        if verify:
            data, digest = download_verified(src, hash_url, label, prog)
        else:
            data, digest = http_get(src, label, prog), None
            prog.done(f"{label} downloaded {human(len(data))}")
    except Exception as e:
        # Fall back to an older cached copy, but only one that still checks out.
        old = read_cached(cpath, verify) if age is not None else None
        if old is None:
            raise
        prog.done(f"{label} download failed ({e}); falling back to "
                  f"cached copy {age_text(age)} old")
        return old, f"stale cache ({age_text(age)} old) after download failed: {e}"

    if verify:
        # Data first, then its checksum: a crash in between leaves a cache
        # entry that fails verification and is simply downloaded again.
        write_atomic(cpath, data)
        write_atomic(cpath + ".sha256",
                     f"{digest}  {os.path.basename(cpath)}\n".encode("ascii"))
    else:
        write_atomic(cpath, data)
    return data, "downloaded"


def parse(lines, wanted, label, prog, nets):
    """Add the source's allocated/assigned IPv4, IPv6 and ASN records to
    nets[cc]. Returns the file's version header as a dict (or {})."""
    total, kept, header = len(lines), 0, {}
    for i, line in enumerate(lines, 1):
        if i % 5000 == 0:
            prog.update(f"{label} parsing {i * 100 // total:3d}% ({i:,}/{total:,} lines, {kept:,} kept)")
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split("|")
        if not header and len(f) >= 6 and re.fullmatch(r"\d+(\.\d+)?", f[0]):
            # version|registry|serial|records|startdate|enddate|UTCoffset
            header = dict(zip(("version", "registry", "serial", "records",
                               "startdate", "enddate", "utcoffset"), f))
            continue
        if len(f) < 7 or f[1] == "*" or f[2] not in ("ipv4", "ipv6", "asn"):
            continue                      # summary lines
        _, cc, typ, start, value, _, status = f[:7]
        cc = cc.upper()
        if status not in ("allocated", "assigned") or not cc or cc == "ZZ":
            continue
        if wanted and cc not in wanted:
            continue
        try:
            if typ == "asn":
                nets[cc]["asn"].append((int(start), int(value)))   # value = ASN count
            elif typ == "ipv4":
                first = ipaddress.IPv4Address(start)
                last = first + int(value) - 1          # value = address count
                nets[cc]["ipv4"].extend(ipaddress.summarize_address_range(first, last))
            else:
                nets[cc]["ipv6"].append(ipaddress.IPv6Network(f"{start}/{value}"))  # value = prefix len
        except ValueError as e:
            prog.done(f"{label} skipping bad line {i}: {line!r} ({e})")
            continue
        kept += 1
    prog.done(f"{label} parsed {total:,} lines, kept {kept:,} records")
    return header


# --------------------------------------------------------------------------
# Router config output, modelled on bgpq4's output formats.
#
# Each renderer produces ONE address family, so every format is written as
# <cc>.v4.<ext> and <cc>.v6.<ext>. A renderer is called as
#   render(af, name, nets, opts)    af = "ipv4" | "ipv6"
# and returns the file's text, or None when the format can't express an
# empty list safely (then no file is written for that family).
# --------------------------------------------------------------------------

class Opts:
    def __init__(self, max_len, action, match, catchall, custom):
        self.max_len = max_len      # {"ipv4": int|None, "ipv6": int|None}  (bgpq4 -R)
        self.action = action        # "deny" | "permit"   (ACLs / filters)
        self.match = match          # "src" | "dst"       (ACLs / filters)
        self.catchall = catchall    # append "permit any" after deny entries
        self.custom = custom        # bgpq4 -F style template
        self.header = ""            # comment text for the top of each file
        self.nft_hook = "input"     # nftables: input | forward | both
        self.ros_wan = "WAN"        # RouterOS interface list for the WAN side, or None
        self.ros_dynamic = False    # RouterOS: RAM-only entries (dynamic=yes)
        self.versioned = False      # set per format by write_outputs
        self.base = ""              # unversioned list name (rule comment)
        self.label = ""             # file name stem, e.g. de.v4
        self.cc = ""


def le_for(net, o, af):
    """bgpq4 -R: the 'le' value to add, or None for an exact match."""
    m = o.max_len[af]
    return m if m is not None and m > net.prefixlen else None


def bird_name(name):
    """BIRD identifiers can't contain '-' and can't start with a digit."""
    n = re.sub(r"[^A-Za-z0-9_]", "_", name)
    return n if n[:1].isalpha() or n[:1] == "_" else "_" + n


def comment(o, lead):
    return "".join(f"{lead} {l}\n" for l in o.header.splitlines())


def r_ios_prefix_list(af, name, nets, o):             # bgpq4 (default)
    kw, any_ = ("ip", "0.0.0.0/0") if af == "ipv4" else ("ipv6", "::/0")
    out = [comment(o, "!"), f"no {kw} prefix-list {name}\n"]
    if not nets:      # same as bgpq4: an empty list must match nothing
        out.append(f"! generated prefix-list {name} is empty\n"
                   f"{kw} prefix-list {name} deny {any_}\n")
    for n in nets:
        le = le_for(n, o, af)
        out.append(f"{kw} prefix-list {name} permit {n}" + (f" le {le}" if le else "") + "\n")
    return "".join(out)


def r_iosxr_prefix_set(af, name, nets, o):            # bgpq4 -X
    if not nets:
        return None
    lines = []
    for n in nets:
        le = le_for(n, o, af)
        lines.append(f" {n}" + (f" le {le}" if le else ""))
    return (comment(o, "!") + f"no prefix-set {name}\nprefix-set {name}\n"
            + ",\n".join(lines) + "\nend-set\n")


def r_ios_acl(af, name, nets, o):
    """IOS / IOS-XE named extended ACL that filters packets (unlike bgpq4 -E,
    whose 'host NET host MASK' lines are for BGP distribute-lists)."""
    if af == "ipv4":
        out = [comment(o, "!"), f"no ip access-list extended {name}\nip access-list extended {name}\n"]
        proto, addr = "ip", (lambda n: f"{n.network_address} {n.hostmask}")
    else:
        out = [comment(o, "!"), f"no ipv6 access-list {name}\nipv6 access-list {name}\n"]
        proto, addr = "ipv6", str
    for n in nets:
        pair = f"{addr(n)} any" if o.match == "src" else f"any {addr(n)}"
        out.append(f" {o.action} {proto} {pair}\n")
    if o.action == "deny" and o.catchall:
        out.append(f" permit {proto} any any\n")
    return "".join(out)


def r_iosxr_acl(af, name, nets, o):
    kw = af        # "ipv4" / "ipv6" are the IOS XR keywords
    out = [comment(o, "!"), f"no {kw} access-list {name}\n{kw} access-list {name}\n"]
    seq = 10
    for n in nets:
        pair = f"{n} any" if o.match == "src" else f"any {n}"
        out.append(f" {seq} {o.action} {kw} {pair}\n")
        seq += 10
    if o.action == "deny" and o.catchall:
        out.append(f" {seq} permit {kw} any any\n")
    return "".join(out)


def r_nxos_acl(af, name, nets, o):
    kw = "ip" if af == "ipv4" else "ipv6"
    out = [comment(o, "!"), f"no {kw} access-list {name}\n{kw} access-list {name}\n"]
    for n in nets:
        pair = f"{n} any" if o.match == "src" else f"any {n}"
        out.append(f"  {o.action} {kw} {pair}\n")
    if o.action == "deny" and o.catchall:
        out.append(f"  permit {kw} any any\n")
    return "".join(out)


def _junos_prefix_list(name, nets):
    return ["replace:\n", f" prefix-list {name} {{\n", *(f"    {n};\n" for n in nets), " }\n"]


def r_junos_prefix_list(af, name, nets, o):           # bgpq4 -J
    if not nets:
        return None
    return comment(o, "#") + "policy-options {\n" + "".join(_junos_prefix_list(name, nets)) + "}\n"


def r_junos_route_filter_list(af, name, nets, o):     # bgpq4 -Jz
    if not nets:
        return None
    out = [comment(o, "#"), "policy-options {\n", f"replace:\n  route-filter-list {name} {{\n"]
    for n in nets:
        le = le_for(n, o, af)
        out.append(f"    {n} " + (f"upto /{le}" if le else "exact") + ";\n")
    out.append("  }\n}\n")
    return "".join(out)


def r_junos_filter(af, name, nets, o):
    """Prefix-list plus a firewall filter that references it, ready to apply
    with e.g. 'set interfaces xe-0/0/0 unit 0 family inet filter input NAME-filter'."""
    if not nets:
        return None
    fam = "inet" if af == "ipv4" else "inet6"
    key = "source-prefix-list" if o.match == "src" else "destination-prefix-list"
    act = "discard" if o.action == "deny" else "accept"
    out = [comment(o, "#"), "policy-options {\n", *_junos_prefix_list(name, nets), "}\n",
           "firewall {\n"
           f"    family {fam} {{\n"
           f"    replace:\n"
           f"        filter {name}-filter {{\n"
           f"            term {name} {{\n"
           f"                from {{\n"
           f"                    {key} {{\n"
           f"                        {name};\n"
           f"                    }}\n"
           f"                }}\n"
           f"                then {{\n"
           f"                    count {name};\n"
           f"                    {act};\n"
           f"                }}\n"
           f"            }}\n"]
    if o.action == "deny" and o.catchall:
        out.append("            term default {\n"
                   "                then accept;\n"
                   "            }\n")
    out.append("        }\n    }\n}\n")
    return "".join(out)


def r_bird(af, name, nets, o):                        # bgpq4 -b
    if not nets:
        return None
    items = []
    for n in nets:
        le = le_for(n, o, af)
        items.append(f"    {n}" + (f"{{{n.prefixlen},{le}}}" if le else ""))
    return comment(o, "#") + f"define {bird_name(name)} = [\n" + ",\n".join(items) + "\n];\n"


def r_json(af, name, nets, o):                        # bgpq4 -j
    entries = []
    for n in nets:
        le = le_for(n, o, af)
        e = {"prefix": str(n), "exact": le is None}
        if le:
            e["less-equal"] = le
        entries.append(e)
    return json.dumps({name: entries}, indent=1) + "\n"


def nft_name(name):
    """nftables identifiers: start with a letter; letters, digits, _ - . /"""
    n = re.sub(r"[^A-Za-z0-9_.\-]", "_", name)
    return n if n[:1].isalpha() else "t" + n


def r_nftables(af, name, nets, o):
    """A self-contained nftables table per address family (family ip / ip6),
    reloaded atomically: 'nft -f' applies the whole file as one transaction,
    and the create-delete-recreate idiom replaces any previous copy of the
    table without a moment where it is missing or half-filled."""
    fam, typ, kw = ("ip", "ipv4_addr", "ip") if af == "ipv4" else ("ip6", "ipv6_addr", "ip6")
    t = nft_name(name)
    addr = "saddr" if o.match == "src" else "daddr"
    # deny: drop what matches. permit: an allow-list, drop everything else.
    rule = (f"{kw} {addr} @prefixes counter drop" if o.action == "deny"
            else f"{kw} {addr} != @prefixes counter drop")
    hooks = ("input", "forward") if o.nft_hook == "both" else (o.nft_hook,)
    out = [comment(o, "#"),
           f"# load with: nft -f <this file>   (atomic; replaces table {fam} {t})\n",
           f"table {fam} {t}\ndelete table {fam} {t}\n",
           f"table {fam} {t} {{\n",
           "    set prefixes {\n",
           f"        type {typ}; flags interval; auto-merge;\n"]
    if nets:
        out.append("        elements = {\n")
        out.extend(f"            {n},\n" for n in nets)
        out.append("        }\n")
    out.append("    }\n")
    for h in hooks:
        out.append(f"    chain {h} {{\n"
                   f"        type filter hook {h} priority filter - 10; policy accept;\n"
                   f"        {rule}\n"
                   "    }\n")
    out.append("}\n")
    return "".join(out)


# MikroTik RouterOS v7: firewall address lists, matched by a raw rule (deny,
# dropped before connection tracking) or by filter rules (permit = allow-list,
# new connections only, so replies to your own traffic still get through).
# The rules carry the unversioned list name as their comment; that is how the
# setup, activate and cleanup files find them.

def ros_ip(af):
    return "ip" if af == "ipv4" else "ipv6"


def ros_in_use(af, name):
    """RouterOS expression: number of raw + filter rules that reference list
    `name` (also as !name) in src- or dst-address-list."""
    w = (f'where src-address-list~"^!?{name}\\$" or dst-address-list~"^!?{name}\\$"')
    return (f"([:len [/{ros_ip(af)} firewall raw find {w}]] + "
            f"[:len [/{ros_ip(af)} firewall filter find {w}]])")


def ros_rules(af, name, o):
    """(menu, [rule arguments...]) for the firewall rule(s) that use the list."""
    ip, wan = ros_ip(af), o.ros_wan
    if o.action == "deny":
        args = (f"chain=prerouting action=drop src-address-list={name}"
                + (f" in-interface-list={wan}" if wan else "")) if o.match == "src" else \
               f"chain=prerouting action=drop dst-address-list={name}"
        return f"/{ip} firewall raw", [args]
    if o.match == "src":
        cond = f"connection-state=new src-address-list=!{name}" + (f" in-interface-list={wan}" if wan else "")
        return f"/{ip} firewall filter", [f"chain=input action=drop {cond}",
                                          f"chain=forward action=drop {cond}"]
    cond = f"connection-state=new dst-address-list=!{name}" + (f" out-interface-list={wan}" if wan else "")
    return f"/{ip} firewall filter", [f"chain=forward action=drop {cond}"]


ROUTEROS_EXPERIMENTAL = ("# EXPERIMENTAL: generated from MikroTik's RouterOS v7 documentation but not\n"
                         "# yet tested on a router. Test on a lab or non-critical device first.\n")


def r_routeros(af, name, nets, o):
    menu = f"/{ros_ip(af)} firewall address-list"
    out = [comment(o, "#"), ROUTEROS_EXPERIMENTAL]
    if o.versioned:
        out.append(f"# versioned list: import this, then {o.label}.activate.rsc, then {o.label}.cleanup.rsc\n"
                   f"# (run {o.label}.setup.rsc once first, to create the firewall rule).\n"
                   f"# Stops without changing anything if this version is already in use;\n"
                   f"# otherwise clears any partial earlier load of this version first.\n"
                   f":if ({ros_in_use(af, name)} > 0) do={{ :error \"{name} is already in use: nothing to load\" }}\n")
    else:
        out.append("# Replaces the list in place: it is briefly empty while this file loads.\n"
                   "# Use --versioned to load a new list alongside the old one instead.\n")
    out.append(f"{menu} remove [find list=\"{name}\"]\n{menu}\n")
    dyn = " dynamic=yes" if o.ros_dynamic else ""
    out.extend(f"add list={name} address={n}{dyn}\n" for n in nets)
    return "".join(out)


def ros_setup(af, name, o):
    """Create the firewall rule(s) once, tagged with the unversioned name."""
    rmenu, rules = ros_rules(af, name, o)
    out = [comment(o, "#"), ROUTEROS_EXPERIMENTAL,
           f"# One-time setup: creates the firewall rule(s) for {o.base} unless a rule\n"
           f"# with comment \"{o.base}\" already exists. Import the list file first.\n"]
    if rmenu.endswith("filter"):
        out.append("# Filter rules are placed at the top of the filter table, ahead of the\n"
                   "# default 'drop all not coming from LAN' rule; check the order afterwards.\n")
    adds = []
    for r in rules:
        if rmenu.endswith("filter"):
            adds.append(f":if ([:len [{rmenu} find]] > 0) do={{ {rmenu} add {r} comment=\"{o.base}\" "
                        f"place-before=0 }} else={{ {rmenu} add {r} comment=\"{o.base}\" }}")
        else:
            adds.append(f"{rmenu} add {r} comment=\"{o.base}\"")
    out.append(f":if ([:len [{rmenu} find comment=\"{o.base}\"]] = 0) do={{\n"
               + "".join(f"    {x}\n" for x in adds) + "}\n")
    return "".join(out)


def ros_activate(af, name, nets, o):
    rmenu, _ = ros_rules(af, name, o)
    key = "src-address-list" if o.match == "src" else "dst-address-list"
    neg = "" if o.action == "deny" else "!"
    return (comment(o, "#") + ROUTEROS_EXPERIMENTAL +
            f"# Switch the firewall rule(s) tagged \"{o.base}\" to {name}.\n"
            f":if ([:len [{rmenu} find comment=\"{o.base}\"]] = 0) do={{ :error \"no rule with "
            f"comment {o.base}: import {o.label}.setup.rsc first\" }}\n"
            + (f":if ([:len [/{ros_ip(af)} firewall address-list find list=\"{name}\"]] = 0) do={{ :error \"list "
               f"{name} is not loaded: import {o.label}.rsc first\" }}\n" if nets else
               f"# {o.base} has no prefixes this run: the rule will match nothing"
               + (" (with permit, it blocks all new connections).\n" if o.action == "permit" else ".\n")) +
            f"{rmenu} set [find comment=\"{o.base}\"] {key}={neg}{name}\n")


def ros_cleanup(af, name, retired, o):
    menu = f"/{ros_ip(af)} firewall address-list"
    return (comment(o, "#") + ROUTEROS_EXPERIMENTAL +
            f"# Remove superseded versions of {o.base}; the current version is {name}.\n"
            f"# Each list is only removed if no raw or filter rule still uses it.\n" +
            "".join(f":if ({ros_in_use(af, r)} = 0) do={{ {menu} remove [find list=\"{r}\"] }} "
                    f"else={{ :put \"{r} still in use: kept\" }}\n" for r in retired))


def r_custom(af, name, nets, o):                      # bgpq4 -F
    out = []
    for n in nets:
        subs = {"n": str(n.network_address), "l": str(n.prefixlen), "N": name,
                "m": str(n.netmask) if af == "ipv4" else str(n.prefixlen),
                "i": str(n.hostmask) if af == "ipv4" else str(n.prefixlen),
                "c": o.cc, "%": "%"}
        out.append(re.sub(r"%(.)", lambda m: subs.get(m.group(1), m.group(0)), o.custom))
    return "".join(out)


FORMATS = {
    # name: (renderer, file extension, uses --max-length, description)
    "plain":                   (None, "txt", False, "one prefix per line (default)"),
    "ios-prefix-list":         (r_ios_prefix_list, "conf", True, "Cisco IOS/IOS-XE/NX-OS ip prefix-list (bgpq4)"),
    "iosxr-prefix-set":        (r_iosxr_prefix_set, "conf", True, "Cisco IOS XR prefix-set (bgpq4 -X)"),
    "ios-acl":                 (r_ios_acl, "conf", False, "Cisco IOS/IOS-XE extended packet-filter ACL"),
    "iosxr-acl":               (r_iosxr_acl, "conf", False, "Cisco IOS XR packet-filter ACL"),
    "nxos-acl":                (r_nxos_acl, "conf", False, "Cisco NX-OS packet-filter ACL"),
    "junos-prefix-list":       (r_junos_prefix_list, "conf", False, "Juniper prefix-list (bgpq4 -J)"),
    "junos-route-filter-list": (r_junos_route_filter_list, "conf", True, "Juniper route-filter-list (bgpq4 -Jz)"),
    "junos-filter":            (r_junos_filter, "conf", False, "Juniper prefix-list + firewall filter"),
    "nftables":                (r_nftables, "nft", False, "Linux nftables table + set + filter chain (atomic reload)"),
    "routeros":                (r_routeros, "rsc", False, "EXPERIMENTAL: MikroTik RouterOS v7 address list (+ setup file)"),
    "bird":                    (r_bird, "conf", True, "BIRD prefix set (bgpq4 -b)"),
    "json":                    (r_json, "json", True, "JSON (bgpq4 -j)"),
    "custom":                  (r_custom, "txt", False, "per-prefix template from --custom-format (bgpq4 -F)"),
}


# Every output file written or removed this run, for the summary.
WRITTEN, REMOVED = [], []


def write_text(path, text):
    tmp = path + ".part"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)
    WRITTEN.append(path)


def remove_stale(path):
    """Remove an output file an earlier run left behind (if there is one)."""
    if os.path.exists(path):
        os.remove(path)
        REMOVED.append(path)




# --------------------------------------------------------------------------
# Versioned names for Cisco (safe replacement), exclusions, groups,
# change/age guardrails, ASN lists and the run summary.
# --------------------------------------------------------------------------

SCRIPT_VERSION = "1.5"
STATE_FILE = ".state.json"
RETIRED_KEEP = 5                      # old versions listed in cleanup files

# Cisco formats are replaced by "delete, then recreate", which briefly leaves
# an applied list empty or missing. --versioned gives them content-derived
# names instead, so a new list can be loaded alongside the old one and the
# interface/policy switched over before the old one is removed. (Junos
# 'load replace' + commit is atomic, so Juniper formats keep fixed names.)
CISCO_FORMATS = ("ios-prefix-list", "iosxr-prefix-set", "ios-acl", "iosxr-acl", "nxos-acl")
VERSIONED_FORMATS = CISCO_FORMATS + ("routeros",)


def parse_max_length(s):
    """'-R' style: 'V4,V6' e.g. '24,48' or '32,128'; '-' leaves a family exact."""
    parts = s.split(",")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError("use V4,V6, e.g. 24,48 or 32,128 ('-' = exact for that family)")
    out = {}
    for af, p, top in (("ipv4", parts[0], 32), ("ipv6", parts[1], 128)):
        p = p.strip()
        if p in ("", "-"):
            out[af] = None
            continue
        if not p.isdigit() or not 1 <= int(p) <= top:
            raise argparse.ArgumentTypeError(f"{af} max length must be 1-{top}, got {p!r}")
        out[af] = int(p)
    return out


def cisco_remove(fmt, af, name):
    v4 = af == "ipv4"
    return {
        "ios-prefix-list": f"no {'ip' if v4 else 'ipv6'} prefix-list {name}",
        "iosxr-prefix-set": f"no prefix-set {name}",
        "ios-acl": f"no ip access-list extended {name}" if v4 else f"no ipv6 access-list {name}",
        "iosxr-acl": f"no {af} access-list {name}",
        "nxos-acl": f"no {'ip' if v4 else 'ipv6'} access-list {name}",
    }[fmt]


def list_version(nets):
    """Short content hash: identical lists always get the same version, so
    re-running on unchanged data doesn't create a new list on the router."""
    return hashlib.sha256("".join(f"{n}\n" for n in nets).encode()).hexdigest()[:8]


def addr_count(nets):
    return sum(n.num_addresses for n in nets)


def load_exclusions(values):
    """--exclude values: prefixes, comma-separated, or @file (one per line,
    '#' comments). Returns collapsed {"ipv4": [...], "ipv6": [...]}."""
    v4, v6 = [], []
    for v in values or []:
        for item in v.split(","):
            item = item.strip()
            if not item:
                continue
            if item.startswith("@"):
                with open(item[1:], encoding="utf-8") as f:
                    entries = [l.split("#")[0].strip() for l in f]
            else:
                entries = [item]
            for e in filter(None, entries):
                try:
                    n = ipaddress.ip_network(e, strict=False)
                except ValueError:
                    sys.exit(f"Error: bad --exclude entry {e!r}")
                (v4 if n.version == 4 else v6).append(n)
    return {"ipv4": sorted(ipaddress.collapse_addresses(v4)),
            "ipv6": sorted(ipaddress.collapse_addresses(v6))}


def subtract(nets, excl):
    """Remove the excluded ranges from a sorted, collapsed list of networks."""
    if not excl:
        return nets
    starts = [int(e.network_address) for e in excl]
    out = []
    for n in nets:
        lo, hi = int(n.network_address), int(n.broadcast_address)
        # Exclusions are collapsed and sorted, so the ones overlapping n are
        # a contiguous run ending just before bisect(starts, hi).
        i = bisect.bisect_right(starts, hi) - 1
        hits = []
        while i >= 0 and int(excl[i].broadcast_address) >= lo:
            hits.append(excl[i])
            i -= 1
        pieces = [n]
        for e in hits:
            nxt = []
            for p in pieces:
                if not p.overlaps(e):
                    nxt.append(p)
                elif not p.supernet_of(e) or p == e:
                    continue                       # e covers p entirely
                else:
                    nxt.extend(p.address_exclude(e))
            pieces = nxt
        out.extend(pieces)
    return sorted(ipaddress.collapse_addresses(out))


def change_stats(old, new):
    """Addresses added/removed between two lists, and the change as a
    percentage of the old list's size (None if there was no old list)."""
    old_t, new_t = addr_count(old), addr_count(new)
    union_t = addr_count(ipaddress.collapse_addresses(list(old) + list(new)))
    added, removed = union_t - old_t, union_t - new_t
    pct = (added + removed) * 100 / old_t if old_t else None
    return {"added": added, "removed": removed, "pct": pct}


def data_date(header):
    """The date the data describes, from the file header (enddate, or a
    date-shaped serial). None if neither looks like YYYYMMDD."""
    for k in ("enddate", "serial"):
        v = header.get(k, "")
        if re.fullmatch(r"(19|20)\d{6}", v):
            try:
                return datetime.strptime(v, "%Y%m%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return None


def off_or_number(kind):
    def conv(s):
        if s.lower() in ("off", "none"):
            return None
        try:
            v = float(s)
        except ValueError:
            raise argparse.ArgumentTypeError(f"expected a number or 'off', got {s!r}")
        if v < 0:
            raise argparse.ArgumentTypeError(f"{kind} can't be negative")
        return v
    return conv


def parse_group(s):
    name, sep, members = s.partition("=")
    name = name.strip()
    ccs = [c.strip().upper() for c in members.split(",") if c.strip()]
    if not sep or not ccs:
        raise argparse.ArgumentTypeError(f"use NAME=CC,CC,... e.g. EMBARGO=CU,IR,KP; got {s!r}")
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,32}", name):
        raise argparse.ArgumentTypeError(
            f"group name {name!r} must be 3-32 letters, digits, _ or - "
            "(3+ so it can't clash with a country code)")
    return name, ccs


def load_state(outdir):
    try:
        with open(os.path.join(outdir, STATE_FILE), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"lists": {}, "names": {}}


def write_outputs(unit, fam_nets, formats, a, o, stamp, names_state):
    """Write every requested format for one country or group, one file per
    address family, plus activate/cleanup files for versioned Cisco lists.
    Updates names_state[unit] in place. Returns (files written, names used)."""
    written, used, changed = 0, {}, {}
    o.cc = unit
    label = unit.lower()
    for fmt in formats:
        render, ext, _, _ = FORMATS[fmt]
        d = a.outdir if fmt == "plain" else os.path.join(a.outdir, fmt)
        os.makedirs(d, exist_ok=True)
        for af, tag in (("ipv4", "v4"), ("ipv6", "v6")):
            nets = fam_nets[af]
            path = os.path.join(d, f"{label}.{tag}.{ext}")
            fam = "IPv4" if af == "ipv4" else "IPv6"
            name = None
            if fmt == "plain":
                text = "".join(f"{n}\n" for n in nets)
            else:
                name = a.name.format(cc=label, CC=unit, af=tag, AF=tag.upper())
                versioned = a.versioned and fmt in VERSIONED_FORMATS
                o.base, o.versioned, o.label = name, versioned, f"{label}.{tag}"
                if versioned:
                    name = f"{name}-{list_version(nets)}"
                o.header = (f"{unit} {fam}: {len(nets)} prefixes\n"
                            f"generated by rir_country_blocks.py at {stamp} from {a.source_desc}")
                text = render(af, name, nets, o)
                if versioned and fmt in CISCO_FORMATS and text is not None:
                    # A versioned list is only ever created, never deleted and
                    # rebuilt: if this exact version is already on the router
                    # (same content, same name), re-loading must not remove it.
                    rm = cisco_remove(fmt, af, name) + "\n"
                    text = text.replace(rm, "", 1).replace(
                        "\n", f"\n! versioned list: load alongside the current one, switch "
                              f"interfaces/policies to it ({label}.{tag}.activate.conf\n"
                              f"! if --bind-{tag} is used), then apply {label}.{tag}.cleanup.conf\n",
                        1) if rm in text else text
            if text is None:
                # Nothing to write for this family; don't leave a stale file
                # from an earlier run behind.
                remove_stale(path)
                continue
            write_text(path, text)
            written += 1
            if name is None:
                continue
            used.setdefault(fmt, {})[af] = name

            # Track names; for versioned Cisco lists, write activate/cleanup.
            st = names_state.setdefault(unit, {}).setdefault(fmt, {}).setdefault(af, {})
            prev, retired = st.get("current"), st.get("retired", [])
            if prev and prev != name and prev not in retired:
                retired.insert(0, prev)
            retired = [r for r in retired if r != name][:RETIRED_KEEP]
            st["current"], st["retired"] = name, retired
            if a.versioned and fmt in VERSIONED_FORMATS:
                changed.setdefault(fmt, {})[af] = prev != name
            if fmt == "routeros":
                # setup always; activate + cleanup only when versioned
                extra = {"setup": ros_setup(af, name, o)}
                if a.versioned:
                    extra["activate"] = ros_activate(af, name, nets, o)
                    extra["cleanup"] = ros_cleanup(af, name, retired, o) if retired else None
                for kind in ("setup", "activate", "cleanup"):
                    fp = os.path.join(d, f"{label}.{tag}.{kind}.rsc")
                    if extra.get(kind):
                        write_text(fp, extra[kind])
                        written += 1
                    else:
                        remove_stale(fp)
                continue
            if not (a.versioned and fmt in CISCO_FORMATS):
                continue
            act = os.path.join(d, f"{label}.{tag}.activate.conf")
            bind = a.bind_v4 if af == "ipv4" else a.bind_v6
            if bind:
                write_text(act, f"! {unit} {fam}: switch to {name}\n"
                                f"! load {os.path.basename(path)} first\n"
                                + bind.replace("\\n", "\n").format(name=name, old=prev or "") + "\n")
                written += 1
            else:
                remove_stale(act)
            cln = os.path.join(d, f"{label}.{tag}.cleanup.conf")
            if retired:
                write_text(cln, f"! {unit} {fam}: remove superseded versions of this list.\n"
                                f"! Current version is {name}. Apply this ONLY after every\n"
                                f"! interface/policy has been switched to it: on IOS, removing\n"
                                f"! an ACL that is still applied leaves the interface unfiltered.\n"
                                + "".join(cisco_remove(fmt, af, r) + "\n" for r in retired))
                written += 1
            else:
                remove_stale(cln)
    return written, used, changed


def parse_asn_names(data):
    """asn.txt -> {asn: (name, country code or "")}"""
    names = {}
    for line in data.decode("utf-8", "replace").splitlines():
        m = re.match(r"\s*(\d+)\s+(.*?)(?:,\s*([A-Z]{2}))?\s*$", line)
        if m:
            names[int(m.group(1))] = (m.group(2).strip(), m.group(3) or "")
    return names


def write_asn_names(outdir, unit, asns, names):
    """<unit>.asn-names.csv: asn,name,country (country = the holder's, which
    matters for groups). ASNs the names file doesn't know get empty fields.
    Returns how many ASNs had a name."""
    path = os.path.join(outdir, f"{unit.lower()}.asn-names.csv")
    tmp = path + ".part"
    named = 0
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["asn", "name", "country"])
        for n in sorted(asns):
            name, cc = names.get(n, ("", ""))
            named += bool(name)
            w.writerow([n, name, cc])
    os.replace(tmp, path)
    WRITTEN.append(path)
    return named


def write_asn_list(outdir, unit, asns):
    path = os.path.join(outdir, f"{unit.lower()}.asn.txt")
    write_text(path, "".join(f"{n}\n" for n in sorted(asns)))


def expand_asns(ranges):
    out = set()
    for start, count in ranges:
        out.update(range(start, start + count))
    return out


def fmt_pct(p):
    return "new" if p is None else f"{p:.2f}%"


LOCK_FILE = ".lock"


class RunLock:
    """One run per output folder at a time. An OS-level lock on OUTDIR/.lock:
    released automatically when the process exits, however it exits, so a
    crashed run never leaves a stale lock behind."""

    def __init__(self, outdir, wait):
        self.path = os.path.join(outdir, LOCK_FILE)
        self.wait = wait
        self.f = None

    def _try(self):
        try:
            import fcntl
            fcntl.flock(self.f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:                       # Windows
            import msvcrt
            self.f.seek(0)
            msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)

    def acquire(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self.f = open(self.path, "a+")
        deadline = time.monotonic() + self.wait
        while True:
            try:
                self._try()
                break
            except OSError:
                if time.monotonic() >= deadline:
                    self.f.seek(0)
                    holder = self.f.read().strip() or "unknown"
                    self.f.close()
                    return holder
                time.sleep(1)
        self.f.seek(0)
        self.f.truncate()
        self.f.write(f"pid {os.getpid()} since {datetime.now(timezone.utc).isoformat(timespec='seconds')}\n")
        self.f.flush()
        return None


# Output file names the script writes, used by --prune. A file is only ever
# pruned if its name matches one of these AND it sits directly in OUTDIR or in
# a format folder. Units are lower-case country codes or group names.
_UNIT = r"[a-z0-9_-]+"
PRUNE_ROOT = re.compile(rf"^{_UNIT}\.(?:v4\.txt|v6\.txt|asn\.txt|asn-names\.csv)(?:\.part)?$")
PRUNE_FORMAT = re.compile(rf"^{_UNIT}(?:\.v[46])?(?:\.(?:setup|activate|cleanup))?"
                          rf"\.(?:conf|json|nft|rsc|txt)(?:\.part)?$")


def prune_outputs(a, cache_dir):
    """Delete script-made output files that this run didn't write. Returns
    the deleted paths. Never touches the cache, state, summary or lock files,
    other folders, or files whose names the script doesn't produce."""
    keep = {os.path.realpath(p) for p in WRITTEN}
    cache = os.path.realpath(cache_dir)
    root = os.path.realpath(a.outdir)
    pruned = []

    def inside(p):
        rp = os.path.realpath(p)
        return rp == root or rp.startswith(root + os.sep)

    def sweep(folder, pattern, is_root=False):
        # A format folder that is a symlink, or resolves outside OUTDIR, is
        # never swept: pruning must not reach files outside the output folder.
        if not os.path.isdir(folder) or os.path.realpath(folder) == cache:
            return
        if not is_root and (os.path.islink(folder) or not inside(folder)):
            return
        for name in sorted(os.listdir(folder)):
            path = os.path.join(folder, name)
            if (os.path.isfile(path) and not os.path.islink(path) and pattern.match(name)
                    and inside(path) and os.path.realpath(path) not in keep):
                os.remove(path)
                pruned.append(path)

    sweep(a.outdir, PRUNE_ROOT, is_root=True)
    for fmt in FORMATS:
        if fmt == "plain":
            continue
        d = os.path.join(a.outdir, fmt)
        sweep(d, PRUNE_FORMAT)
        try:
            if os.path.isdir(d) and not os.path.islink(d) and not os.listdir(d):
                os.rmdir(d)                   # a format folder left empty
        except OSError:
            pass
    return pruned


def file_listing(paths):
    """summary.txt lines: files grouped by folder, names wrapped at ~100 columns."""
    groups = defaultdict(list)
    for p in paths:
        d, n = os.path.split(p)
        groups[d + "/" if d else "./"].append(n)
    out = []
    for d in sorted(groups):
        out.append(f"  {d} ({len(groups[d])})")
        line = "    "
        for n in sorted(groups[d]):
            if len(line) + len(n) > 100 and line.strip():
                out.append(line.rstrip())
                line = "    "
            line += n + "  "
        out.append(line.rstrip())
    return out


def write_summary(a, summary):
    os.makedirs(a.outdir, exist_ok=True)
    write_text(os.path.join(a.outdir, "summary.json"), json.dumps(summary, indent=1) + "\n")

    L = [f"rir_country_blocks.py {summary['script_version']} run at {summary['generated_at']}",
         f"status: {summary['status']}", "", "sources:"]
    for s in summary["sources"]:
        age = s.get("data_age_days")
        L.append(f"  {s['source']}")
        L.append(f"    {s['obtained']}; {s.get('bytes', 0):,} bytes; sha256 {s.get('sha256', '?')[:16]}...")
        L.append(f"    registry {s.get('registry', '?')}, serial {s.get('serial', '?')}, "
                 f"data date {s.get('data_date') or '?'}"
                 + (f" ({age:.1f} days old)" if age is not None else ""))
    nm = summary.get("asn_names_source")
    if nm:
        L.append(f"  {nm['source']}  (AS names)")
        L.append(f"    {nm['obtained']}" + (f"; {nm['bytes']:,} bytes; {nm['entries']:,} names"
                                                if "entries" in nm else ""))
    if summary["exclusions"]["ipv4"] or summary["exclusions"]["ipv6"]:
        L += ["", "excluded: " + ", ".join(summary["exclusions"]["ipv4"] + summary["exclusions"]["ipv6"])]
    L += ["", f"{'list':<12} {'v4 pfx':>7} {'v4 addresses':>14} {'v4 chg':>8} "
              f"{'v6 pfx':>7} {'v6 /48s':>14} {'v6 chg':>8} {'ASNs':>6}  members"]
    for unit, u in summary["lists"].items():
        v4, v6 = u["ipv4"], u["ipv6"]
        L.append(f"{unit:<12} {v4['prefixes']:>7,} {v4['addresses']:>14,} {fmt_pct(v4['change']['pct']):>8} "
                 f"{v6['prefixes']:>7,} {v6['slash48s']:>14,} {fmt_pct(v6['change']['pct']):>8} "
                 f"{u['asns']:>6,}  {','.join(u['members']) if u['kind'] == 'group' else ''}")
    if summary["warnings"]:
        L += ["", "warnings:"] + [f"  {w}" for w in summary["warnings"]]
    if summary["overridden"]:
        L += ["", "guardrail violations overridden with --force-update:"] + [f"  {w}" for w in summary["overridden"]]
    L += ["", f"files written: {summary['files_written']}"]
    L += file_listing(summary["files"])
    if summary.get("files_pruned"):
        L += ["", f"files pruned (--prune): {len(summary['files_pruned'])}"]
        L += file_listing(summary["files_pruned"])
    if summary["files_removed"]:
        L += ["", f"stale files removed: {len(summary['files_removed'])}"]
        L += file_listing(summary["files_removed"])
    write_text(os.path.join(a.outdir, "summary.txt"), "\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser(
        description="Build per-country IPv4/IPv6 CIDR block lists (and ASN lists) from RIR "
                    "delegated-extended statistics. Uses the combined NRO report "
                    "(SHA-256 verified) by default.",
        epilog="examples:\n"
               "  %(prog)s -c DE,FR            # Germany and France, from the NRO report\n"
               "  %(prog)s --all -o blocks     # every country\n"
               "  %(prog)s -c DE --rir         # use the 5 RIR files instead of the NRO report\n"
               "  %(prog)s -c DE --refresh     # ignore the cache, download again\n"
               "  %(prog)s -c NL ./nro-delegated-stats   # from a local file\n"
               "  %(prog)s -c DE -f junos-filter,ios-acl # router packet filters\n"
               "  %(prog)s -c DE -f ios-prefix-list,junos-route-filter-list -R 32,128\n"
               "                                 # BGP route filters matching any more-specific\n"
               "  %(prog)s -c DE -f custom -F 'deny ip %%n %%i any\\n'\n"
               "  %(prog)s -c DE -f nftables --nft-hook both   # Linux host or gateway\n"
               "  %(prog)s -c DE -f routeros --versioned       # MikroTik RouterOS v7\n"
               "  %(prog)s -g BLOCKED=CN,RU,KP -f ios-acl --exclude @our-space.txt --versioned \\\n"
               "      --bind-v4 'interface Gi0/0/0\\n ip access-group {name} in'\n"
               "                                 # one combined ACL, safe to swap on IOS\n\n"
               "output formats (-f), one file per address family: OUTDIR/<cc>.v4.txt and\n"
               "OUTDIR/<cc>.v6.txt for plain, OUTDIR/<format>/<cc>.v4.<ext> and .v6.<ext> otherwise:\n"
               + "".join(f"  {k:<24} {v[3]}\n" for k, v in FORMATS.items()) +
               "\n-F placeholders: %%n network, %%l length, %%m netmask, %%i wildcard mask\n"
               "(IPv4; for IPv6 %%m/%%i give the length), %%N list name, %%c country, %%%% literal %%;\n"
               "\\n and \\t are expanded. -R applies to: "
               + ", ".join(k for k, v in FORMATS.items() if v[2]) + ".\n\n"
               "Also written every run: OUTDIR/<cc>.asn.txt (ASNs, one per line),\n"
               "OUTDIR/<cc>.asn-names.csv (asn,name,country; from the RIPE NCC's asn.txt,\n"
               "cached like the other downloads; --no-asn-names skips it) and\n"
               "OUTDIR/summary.json + summary.txt (sources, data dates, counts, changes).\n\n"
               "--versioned (Cisco formats): list names get a content hash, e.g. CC-DE-V4-1a2b3c4d.\n"
               "Per list, apply in this order: <cc>.v4.conf (new list, alongside the old one),\n"
               "<cc>.v4.activate.conf (from --bind-v4/--bind-v6), then <cc>.v4.cleanup.conf\n"
               "(removes superseded versions). RouterOS (-f routeros) works the same way with\n"
               "built-in .setup.rsc (once), .activate.rsc and .cleanup.rsc files, no --bind\n"
               "needed. Juniper formats keep fixed names: Junos\n"
               "'load replace' + commit is already atomic.\n\n"
               "Guardrails: nothing is written if any list changes by more than --max-change\n"
               "percent of its addresses since the last run, or if a source's data is older\n"
               "than --max-data-age days. --force-update overrides (recorded in the summary).\n"
               "Exit codes: 0 ok, 1 usage, 2 no matching data, 3 no source fetched, 4 guardrail,\n"
               "5 another run is using the output folder (see --lock-wait).\n\n"
               "Downloaded files are cached and reused for --max-age hours.\n"
               f"NRO report: {NRO_URL}",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sel = ap.add_mutually_exclusive_group()
    sel.add_argument("-c", "--countries", help="comma-separated ISO codes, e.g. DE,FR")
    sel.add_argument("-a", "--all", action="store_true", help="build lists for every country")
    ap.add_argument("-g", "--group", action="append", type=parse_group, default=[], metavar="NAME=CC,CC",
                    help="also build one combined list NAME from these countries (repeatable); "
                         "can be used on its own")
    ap.add_argument("--rir", action="store_true",
                    help="use the five RIR-specific files instead of the combined NRO report")
    ap.add_argument("-o", "--outdir", default="country-blocks",
                    help="output directory (default: %(default)s)")
    ap.add_argument("--cache-dir",
                    help="where downloaded files are kept (default: OUTDIR/cache)")
    ap.add_argument("--max-age", type=float, default=6, metavar="HOURS",
                    help="re-download cached files older than this (default: %(default)g)")
    ap.add_argument("-r", "--refresh", action="store_true",
                    help="re-download even if the cached files are still fresh")
    ap.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    ap.add_argument("--prune", action="store_true",
                    help="after a successful run, delete output files this run didn't write "
                         "(other countries, groups or formats); only files named like the "
                         "script's own output, never the cache, state or your own files")
    ap.add_argument("--lock-wait", type=float, default=0, metavar="SECONDS",
                    help="if another run holds the output folder's lock, wait up to this long "
                         "for it (default: %(default)g = give up at once, exit code 5)")
    ap.add_argument("--no-asn-names", action="store_true",
                    help="don't download AS names or write <cc>.asn-names.csv")

    sf = ap.add_argument_group("filtering and safety")
    sf.add_argument("-x", "--exclude", action="append", metavar="PFX[,PFX]|@FILE",
                    help="never include these prefixes (your own space, partners, ...); "
                         "repeatable; @FILE reads one per line")
    sf.add_argument("--max-change", type=off_or_number("--max-change"), default=25.0, metavar="PCT",
                    help="abort if a list's addresses change by more than PCT%% since the last run "
                         "(default: %(default)g; 'off' disables)")
    sf.add_argument("--max-data-age", type=off_or_number("--max-data-age"), default=3.0, metavar="DAYS",
                    help="abort if a source's data is older than DAYS (default: %(default)g; 'off' disables)")
    sf.add_argument("--force-update", "--force", dest="force", action="store_true",
                    help="write output even if a guardrail check (--max-change, --max-data-age) "
                         "fails, e.g. after a legitimate large change or if the check misfires; "
                         "the override is recorded in the summary")

    g = ap.add_argument_group("router output (modelled on bgpq4)")
    g.add_argument("-f", "--format", default="plain", metavar="FMT[,FMT...]",
                   help="output format(s), comma-separated; see list below (default: plain)")
    g.add_argument("-l", "--name", default="CC-{CC}-{AF}",
                   help="list/ACL name template; {CC}/{cc} = country or group, {AF}/{af} = V4/v4 or V6/v6 "
                        "(default: %(default)s)")
    g.add_argument("-R", "--max-length", type=parse_max_length, metavar="V4,V6",
                   help="also match more-specifics up to this length, e.g. 32,128 "
                        "(adds 'le'/'upto'; route-filter formats only)")
    g.add_argument("-F", "--custom-format", metavar="TEMPLATE",
                   help="per-prefix template for -f custom, like bgpq4 -F")
    g.add_argument("--acl-action", choices=("deny", "permit"), default="deny",
                   help="action for ACL/filter entries (default: %(default)s)")
    g.add_argument("--acl-match", choices=("src", "dst"), default="src",
                   help="match source or destination address (default: %(default)s)")
    g.add_argument("--no-catchall", action="store_true",
                   help="with --acl-action deny, don't append a final 'permit any'")
    g.add_argument("--nft-hook", choices=("input", "forward", "both"), default="input",
                   help="nftables: filter traffic to this host (input), routed through it "
                        "(forward), or both (default: %(default)s)")
    g.add_argument("--routeros-wan", default="WAN", metavar="LIST|none",
                   help="RouterOS: interface list of the WAN side, used to scope the rules "
                        "(default: %(default)s, as in MikroTik's default configuration)")
    g.add_argument("--routeros-dynamic", action="store_true",
                   help="RouterOS: RAM-only entries (dynamic=yes): no storage writes, not in "
                        "exports, but cleared by a reboot until the list is reloaded")
    g.add_argument("--versioned", action="store_true",
                   help="Cisco and RouterOS formats: content-hashed list names plus activate/cleanup files, "
                        "so lists are swapped rather than rebuilt in place")
    g.add_argument("--bind-v4", metavar="TEMPLATE",
                   help="with --versioned: config that applies an IPv4 list, {name} = new list "
                        "(and {old} = previous), \\n for new lines; written to <cc>.v4.activate.conf")
    g.add_argument("--bind-v6", metavar="TEMPLATE", help="the same for IPv6 lists")

    ap.add_argument("sources", nargs="*",
                    help="URLs or local files to use instead of the defaults")

    if len(sys.argv) == 1:
        ap.print_help()
        sys.exit(1)
    a = ap.parse_args()
    if not (a.countries or a.all or a.group):
        ap.error("choose what to build: -c/--countries, -a/--all and/or -g/--group")
    if a.max_age <= 0:
        ap.error("--max-age must be greater than 0")
    if a.rir and a.sources:
        ap.error("--rir can't be combined with explicit sources")
    if (a.bind_v4 or a.bind_v6) and not a.versioned:
        ap.error("--bind-v4/--bind-v6 need --versioned")
    for b in (a.bind_v4, a.bind_v6):
        if b:
            try:
                b.format(name="x", old="y")
            except (KeyError, IndexError, ValueError) as e:
                ap.error(f"bad bind template {b!r} (only {{name}} and {{old}} allowed): {e}")

    formats = list(dict.fromkeys(f.strip().lower() for f in a.format.split(",") if f.strip()))
    bad = [f for f in formats if f not in FORMATS]
    if bad or not formats:
        ap.error(f"unknown format(s): {', '.join(bad) or '(none)'}; choose from {', '.join(FORMATS)}")
    if "custom" in formats and not a.custom_format:
        ap.error("-f custom needs -F/--custom-format")
    if a.custom_format and "custom" not in formats:
        ap.error("-F/--custom-format only applies with -f custom")
    try:
        sample = a.name.format(cc="xx", CC="XX", af="v4", AF="V4")
    except (KeyError, IndexError, ValueError) as e:
        ap.error(f"bad --name template {a.name!r}: {e}")
    if not re.fullmatch(r"[A-Za-z0-9_.:\-]+", sample):
        ap.error("--name must produce only letters, digits and _ . : -")
    if "routeros" in formats and not a.quiet:
        print("Note: -f routeros is EXPERIMENTAL: written from MikroTik's RouterOS v7 documentation "
              "but not yet tested on a router. Test on a lab or non-critical device first.",
              file=sys.stderr)
    if a.versioned and not any(f in VERSIONED_FORMATS for f in formats):
        print("Note: --versioned only affects " + ", ".join(VERSIONED_FORMATS), file=sys.stderr)
    if a.max_length:
        ignored = [f for f in formats if not FORMATS[f][2]]
        if ignored:
            print(f"Note: -R has no effect on {', '.join(ignored)}", file=sys.stderr)
    custom = (a.custom_format or "").replace("\\n", "\n").replace("\\t", "\t")
    opts = Opts(a.max_length or {"ipv4": None, "ipv6": None}, a.acl_action,
                a.acl_match, not a.no_catchall, custom)
    opts.nft_hook = a.nft_hook
    opts.ros_wan = None if a.routeros_wan.lower() == "none" else a.routeros_wan
    opts.ros_dynamic = a.routeros_dynamic
    if opts.ros_wan and not re.fullmatch(r"[A-Za-z0-9_.\-]+", opts.ros_wan):
        ap.error("--routeros-wan must be a plain interface-list name, or 'none'")
    excl = load_exclusions(a.exclude)

    countries = [c.strip().upper() for c in (a.countries or "").split(",") if c.strip()]
    groups = dict()
    for gname, members in a.group:
        if gname.upper() in {k.upper() for k in groups}:
            ap.error(f"group {gname} given twice")
        groups[gname] = members

    # (source, checksum URL or None)
    if a.sources:
        sources = [(s, NRO_HASH_URL if s == NRO_URL else None) for s in a.sources]
    elif a.rir:
        sources = [(u, None) for u in RIR_URLS]
    else:
        sources = [(NRO_URL, NRO_HASH_URL)]
    a.source_desc = ("NRO combined report" if sources == [(NRO_URL, NRO_HASH_URL)]
                     else "5 RIR delegated-extended files" if a.rir
                     else ", ".join(os.path.basename(s) for s, _ in sources))

    cache_dir = a.cache_dir or os.path.join(a.outdir, "cache")
    if a.lock_wait < 0:
        ap.error("--lock-wait can't be negative")
    lock = RunLock(a.outdir, a.lock_wait)
    holder = lock.acquire()
    if holder is not None:
        print(f"Error: another run is using {a.outdir} ({holder}); nothing done. "
              f"Use --lock-wait SECONDS to wait for it.", file=sys.stderr)
        sys.exit(5)
    prog = Progress(a.quiet)
    wanted = None if a.all else set(countries) | {c for m in groups.values() for c in m}
    nets = defaultdict(lambda: {"ipv4": [], "ipv6": [], "asn": []})
    now = datetime.now(timezone.utc)

    failed, src_meta = 0, []
    for n, (src, hash_url) in enumerate(sources, 1):
        label = f"[{n}/{len(sources)}]"
        try:
            data, how = fetch(src, hash_url, label, prog, cache_dir, a.max_age, a.refresh)
        except Exception as e:
            prog.done(f"{label} FAILED to fetch {src}: {e}")
            src_meta.append({"source": src, "obtained": f"FAILED: {e}"})
            failed += 1
            continue
        header = parse(data.decode("utf-8", "replace").splitlines(), wanted, label, prog, nets)
        dd = data_date(header)
        src_meta.append({"source": src, "obtained": how, "bytes": len(data), "sha256": sha256_of(data),
                         **{k: header.get(k) for k in ("registry", "serial", "records")},
                         "data_date": dd.strftime("%Y-%m-%d") if dd else None,
                         "data_age_days": round((now - dd).total_seconds() / 86400, 2) if dd else None})

    if failed == len(sources):
        print("Error: no source could be fetched; nothing written.", file=sys.stderr)
        sys.exit(3)

    warnings = []
    if failed:
        warnings.append(f"{failed} of {len(sources)} sources failed; lists may be incomplete")

    # AS names: optional extra. Failing to get them never fails the run.
    asn_names, names_meta = None, None
    if not a.no_asn_names:
        label = "[names]"
        try:
            data, how = fetch(ASN_NAMES_URL, None, label, prog, cache_dir, a.max_age, a.refresh)
            asn_names = parse_asn_names(data)
            names_meta = {"source": ASN_NAMES_URL, "obtained": how, "bytes": len(data),
                          "sha256": sha256_of(data), "entries": len(asn_names)}
            if not asn_names:
                raise ValueError("no entries could be parsed")
            prog.done(f"{label} {len(asn_names):,} AS names loaded")
        except Exception as e:
            asn_names = None
            names_meta = {"source": ASN_NAMES_URL, "obtained": f"FAILED: {e}"}
            warnings.append(f"AS names unavailable ({e}); <cc>.asn-names.csv not written")
    if wanted:
        missing = sorted(wanted - set(nets))
        if missing:
            warnings.append(f"no records for {', '.join(missing)}")

    # Units to build: individual countries, then groups.
    units = []
    for cc in (sorted(nets) if a.all else countries):
        if cc in nets:
            units.append((cc, "country", [cc]))
    clash = {g for g in groups if g.upper() in {u[0] for u in units}}
    if clash:
        ap.error(f"group name(s) clash with a country: {', '.join(clash)}")
    for gname, members in groups.items():
        units.append((gname, "group", members))
    if not units:
        print("No matching records found.", file=sys.stderr)
        sys.exit(2)

    # Build the final (merged, exclusion-filtered) lists for every unit.
    built = {}
    for i, (unit, kind, members) in enumerate(units, 1):
        prog.update(f"Building lists {i}/{len(units)} ({unit})")
        fam, info = {}, {}
        for af in ("ipv4", "ipv6"):
            raw = sorted(ipaddress.collapse_addresses(
                [n for m in members if m in nets for n in nets[m][af]]))
            fam[af] = subtract(raw, excl[af])
            info[af] = {"excluded_addresses": addr_count(raw) - addr_count(fam[af])}
        asns = expand_asns([r for m in members if m in nets for r in nets[m]["asn"]])
        built[unit] = (kind, members, fam, info, asns)
    prog.done(f"Built {len(units)} list(s)")

    # ---- guardrails: decide before anything is written --------------------
    state = load_state(a.outdir)
    managed = os.path.isfile(os.path.join(a.outdir, STATE_FILE))   # an earlier run was here
    violations = []
    if a.max_data_age is not None:
        for s in src_meta:
            age = s.get("data_age_days")
            if age is None and "FAILED" not in s["obtained"]:
                warnings.append(f"can't tell how old {s['source']} is (no date in its header)")
            elif age is not None and age > a.max_data_age:
                violations.append(f"{s['source']}: data dated {s['data_date']} is {age:.1f} days old "
                                  f"(limit {a.max_data_age:g})")
    for unit, (kind, members, fam, info, asns) in built.items():
        prev = state.get("lists", {}).get(unit, {})
        for af in ("ipv4", "ipv6"):
            old = [ipaddress.ip_network(p) for p in prev.get(af, [])]
            ch = change_stats(old, fam[af]) if unit in state.get("lists", {}) else \
                {"added": addr_count(fam[af]), "removed": 0, "pct": None}
            info[af]["change"] = ch
            if a.max_change is not None and ch["pct"] is not None and ch["pct"] > a.max_change:
                violations.append(f"{unit} {af}: {ch['pct']:.1f}% of addresses changed since last run "
                                  f"(+{ch['added']:,} / -{ch['removed']:,}; limit {a.max_change:g}%)")
    # A requested country that has vanished from the data entirely.
    for cc in countries:
        if cc not in nets and any(state.get("lists", {}).get(cc, {}).values()):
            violations.append(f"{cc}: no records at all this run, but it had prefixes last run")

    overridden = []
    if violations:
        if not a.force:
            print("Guardrail check failed; nothing written (use --force-update to override):", file=sys.stderr)
            for v in violations:
                print(f"  {v}", file=sys.stderr)
            sys.exit(4)
        overridden = violations
        for v in violations:
            print(f"Warning (--force-update): {v}", file=sys.stderr)

    # ---- write -------------------------------------------------------------
    os.makedirs(a.outdir, exist_ok=True)
    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    files, lists_summary = 0, {}
    names_state = state.setdefault("names", {})
    for i, (unit, (kind, members, fam, info, asns)) in enumerate(built.items(), 1):
        prog.update(f"Writing lists {i}/{len(built)} ({unit})")
        n, used, vchanged = write_outputs(unit, fam, formats, a, opts, stamp, names_state)
        write_asn_list(a.outdir, unit, asns)
        if asn_names is not None:
            named = write_asn_names(a.outdir, unit, asns, asn_names)
        else:
            named = None
            remove_stale(os.path.join(a.outdir, f"{unit.lower()}.asn-names.csv"))
        files += n + 1
        state.setdefault("lists", {})[unit] = {af: [str(x) for x in fam[af]] for af in ("ipv4", "ipv6")}
        lists_summary[unit] = {
            "kind": kind, "members": members, "asns": len(asns), "asns_named": named,
            "ipv4": {"prefixes": len(fam["ipv4"]), "addresses": addr_count(fam["ipv4"]), **info["ipv4"]},
            "ipv6": {"prefixes": len(fam["ipv6"]), "slash48s": addr_count(fam["ipv6"]) >> 80,
                     "addresses": str(addr_count(fam["ipv6"])), **{k: (str(v) if k == "excluded_addresses" else v)
                                                                  for k, v in info["ipv6"].items()}},
            "names": used,
        }
        if vchanged:
            lists_summary[unit]["new_version"] = vchanged
        if kind == "group":
            lists_summary[unit]["missing_members"] = [m for m in members if m not in nets]
        for af in ("ipv4", "ipv6"):
            ch = lists_summary[unit][af]["change"]
            if af == "ipv6":
                lists_summary[unit][af]["change"] = {**ch, "added": str(ch["added"]), "removed": str(ch["removed"])}
    pruned = []
    if a.prune and not managed:
        warnings.append(f"--prune skipped: {a.outdir} has no {STATE_FILE} from an earlier run, so it "
                        "may not be a folder this script manages; prune works from the next run")
    elif a.prune:
        pruned = prune_outputs(a, cache_dir)
        # Forget pruned lists too, so a list added back later is treated as
        # new rather than compared with an old baseline.
        for key in ("lists", "names"):
            state[key] = {u: v for u, v in state.get(key, {}).items() if u in built}
        if pruned:
            prog.done(f"Pruned {len(pruned)} file(s) this run didn't write")
    state["updated"] = now.isoformat(timespec="seconds")
    write_text(os.path.join(a.outdir, STATE_FILE), json.dumps(state) + "\n")

    summary = {
        "script_version": SCRIPT_VERSION,
        "generated_at": now.isoformat(timespec="seconds"),
        "command": " ".join(sys.argv),
        "status": "forced" if overridden else "ok",
        "sources": src_meta,
        "asn_names_source": names_meta,
        "options": {"formats": formats, "name_template": a.name, "max_length": a.max_length,
                    "acl_action": a.acl_action, "acl_match": a.acl_match, "catchall": not a.no_catchall,
                    "versioned": a.versioned, "max_change_pct": a.max_change,
                    "max_data_age_days": a.max_data_age, "groups": groups},
        "exclusions": {af: [str(x) for x in excl[af]] for af in ("ipv4", "ipv6")},
        "lists": lists_summary,
        "warnings": warnings,
        "overridden": overridden,
        # the summary's own two files are listed too: they are written next
        "files_written": len(WRITTEN) + 2,
        "files": sorted([os.path.relpath(p, a.outdir) for p in WRITTEN] + ["summary.json", "summary.txt"]),
        "files_removed": sorted(os.path.relpath(p, a.outdir) for p in REMOVED),
        "files_pruned": sorted(os.path.relpath(p, a.outdir) for p in pruned),
    }
    write_summary(a, summary)
    prog.done(f"Wrote {summary['files_written']} files for {len(built)} list(s) in {len(formats)} format(s) "
              f"({', '.join(formats)}) to {a.outdir}/  (see summary.txt)")
    for w in warnings:
        print(f"Warning: {w}", file=sys.stderr)


if __name__ == "__main__":
    main()
