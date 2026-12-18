# rir_country_blocks

Builds per-country IPv4/IPv6 prefix lists and ASN lists from the RIRs'
delegated-extended statistics, as plain text or router/firewall config
(Cisco, Juniper, nftables, MikroTik, BIRD, JSON).

Python 3.8+, standard library only.

```sh
./rir_country_blocks.py -c DE,FR     # specific countries
./rir_country_blocks.py --all        # every country
./rir_country_blocks.py --help       # full options
```

See [GUIDE.md](GUIDE.md) for the full user guide.

## Licence

MIT. See [LICENSE](LICENSE).
