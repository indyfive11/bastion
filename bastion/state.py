"""bastion state — machine.conf / secrets.conf read+write and machine.env rendering.

Key invariants (founding document §3 #8, §8):
  * machine.conf (topology/layers) and secrets.conf (API keys) are read by SEPARATE
    functions and never merged. The template config dict NEVER contains secrets.
  * secrets.conf is written chmod 600 and is never rendered into any committed output.
  * `bastion generate` renders machine.env — a flat, shell-sourceable file the operational
    scripts read — from machine.conf only.
"""
from __future__ import annotations

import configparser
import ipaddress
import os
import re
from pathlib import Path

# Standard search order for a real machine.conf (system install, then user install).
DEFAULT_CONF_PATHS = (
    Path("/etc/bastion/machine.conf"),
    Path.home() / ".config/bastion/machine.conf",
)

# machine.conf schema version. Bump when a release renames/repurposes a conf key; add the matching
# step to _MIGRATIONS so `bastion migrate` carries old configs forward. A conf with no
# [machine] schema_version is version 0 (pre-versioning) and migrates up to here. (F5)
CONF_SCHEMA_VERSION = 2


def _parser() -> configparser.ConfigParser:
    # interpolation=None: values may contain '%' or '$' literally (paths, URLs).
    # inline_comment_prefixes left at default (None): a value may contain '#'
    # (e.g. dns_upstream = 127.0.0.1#5335). Comments must be on their own lines.
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str  # preserve key case as written (keys are lowercase by convention)
    return cp


def load_conf(path: str | Path) -> dict[str, dict[str, str]]:
    """Load an INI file into a nested ``{section: {key: value}}`` dict.

    Used for machine.conf. Does NOT read secrets — secrets live in their own file and are
    loaded only by :func:`load_secrets`.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"config not found: {path}")
    cp = _parser()
    cp.read(path)
    return {section: dict(cp.items(section)) for section in cp.sections()}


def find_conf(explicit: str | Path | None = None) -> Path:
    """Resolve which machine.conf to use: explicit arg, else the default search order."""
    if explicit:
        return Path(explicit)
    for candidate in DEFAULT_CONF_PATHS:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "no machine.conf found (looked in: "
        + ", ".join(str(p) for p in DEFAULT_CONF_PATHS)
        + "); pass --conf or run `bastion setup`"
    )


def write_conf(config: dict[str, dict[str, str]], path: str | Path) -> None:
    """Write a nested dict back to an INI file at ``path``, atomically.

    Render to a temp file in the same directory then ``os.replace()`` — a crash or
    interruption mid-write can never leave a truncated/corrupt machine.conf on disk
    (the live file is either the old contents or the complete new contents).
    """
    cp = _parser()
    for section, items in config.items():
        cp[section] = {k: str(v) for k, v in items.items()}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        with tmp.open("w") as fh:
            cp.write(fh)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def load_secrets(path: str | Path) -> dict[str, str]:
    """Load secrets.conf [secrets] section. Kept entirely separate from machine.conf."""
    path = Path(path)
    if not path.is_file():
        return {}
    cp = _parser()
    cp.read(path)
    return dict(cp.items("secrets")) if cp.has_section("secrets") else {}


def write_secrets(secrets: dict[str, str], path: str | Path) -> None:
    """Write secrets.conf chmod 600, atomically. Never rendered into any template output.

    The temp file is created 0600 from the start, so the secret never touches disk
    world-readable; ``os.replace()`` then swaps it into place (the destination inherits
    the temp file's 0600 mode), so a crash mid-write can't leave a partial or
    wrongly-permissioned secrets file.
    """
    cp = _parser()
    cp["secrets"] = {k: str(v) for k, v in secrets.items()}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            cp.write(fh)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def atomic_write_private(out: str | Path, text: str) -> None:
    """Write ``text`` to ``out`` atomically at mode 0600 — the secret/private-file sibling of
    ``layers.base.atomic_write_text`` (whose temp is created world-readable, so it must not be used
    for secrets). Render to a temp file created 0600-from-the-start in the SAME directory, fsync it,
    then ``os.replace`` into place. Two guarantees the old ``os.open(final, O_TRUNC)`` idiom lacked:
      * the secret bytes never touch disk world-readable, even briefly (the temp is 0600 before the
        first write), and a crash/EIO/ENOSPC mid-write can never leave a truncated FINAL file — the
        destination is either the old complete contents or the new complete contents;
      * ``os.replace`` repoints the destination at the temp's fresh 0600 inode, so an
        over-permissioned pre-existing file is corrected with no separate post-write chmod window.
    """
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, out)
    finally:
        if tmp.exists():
            tmp.unlink()


# --- machine.env rendering -------------------------------------------------
#
# (env_var, section, key) mapping for the flat shell file the operational scripts source.
# Scripts carry generic fallbacks, so a blank value here is fine.
ENV_MAP: tuple[tuple[str, str, str], ...] = (
    # Ownership mode — read by net-rollback so a cooperative rollback deletes only bastion's own
    # table (`nft delete table $NFT_TABLE`) instead of `nft flush ruleset` (which would wipe
    # co-resident libvirt/docker tables). Blank -> the script defaults to exclusive.
    ("FIREWALL_SCOPE", "machine", "firewall_scope"),
    ("LAN_IF", "interfaces", "lan"),
    ("WAN_IF", "interfaces", "wan"),
    ("ZT_IF", "interfaces", "zt_iface"),
    ("RELAY_IF", "interfaces", "wg_vps_iface"),
    ("WG_SERVER_IF", "interfaces", "wg_server_iface"),
    ("LAN_NET", "network", "lan_cidr"),
    ("LAN_IP", "network", "lan_ip"),
    ("GATEWAY", "network", "gateway"),
    ("DNS_UPSTREAM", "network", "dns_upstream"),
    # Inbound mgmt hosts — read by edge-reconciler so a poisoned IP feed can never block the
    # operator's own management source (F3 self-lockout guard; the IP twin of the DNS never-sink).
    ("TRUSTED_HOSTS", "network", "trusted_hosts"),
    # CDN/reverse-proxy edge ranges (e.g. Cloudflare) — read by edge-reconciler and folded into the
    # never-block allowlist so a crowdsec ban keyed on a proxy EDGE IP (the source crowdsec sees for a
    # CDN-fronted vhost) can never blackhole the CDN itself (H14). Belt-only: unlike trusted_hosts this
    # opens NO inbound access; it never renders into an nft set.
    ("TRUSTED_PROXIES", "network", "trusted_proxies"),
    # Installation-specific never-block CIDRs — the operator's own INBOUND peers/tunnels/mgmt sources
    # that must never be auto-banned. Folded into the reconciler's never-block allowlist like
    # trusted_hosts, but with a machine.conf home so `generate` can't clobber them (they never live in
    # policy.allowlist). Belt-only: opens NO inbound access; never renders into an nft set; folded via
    # env_protected_nets (NOT trusted_proxy_nets) so it is NOT counted toward the H14 cdn_blind signal.
    ("ALLOWLIST_EXTRA", "network", "allowlist_extra"),
    ("RELAY_DST", "monitoring", "relay_dst"),
    # Public endpoint of the upstream relay/tunnel — folded into the reconciler's never-block
    # allowlist (the public twin of RELAY_DST, which is the tunnel's inner IP) so a poisoned feed
    # can't blackhole the uplink's far end.
    ("RELAY_ENDPOINT", "monitoring", "relay_endpoint"),
    ("NM_CONN", "monitoring", "nm_conn"),
    ("EGRESS_PROBE", "monitoring", "egress_probe"),
    # IP-blocklist feed URLs (edge-feed-fetch); blank -> the script's built-in defaults.
    ("FEED_SOURCES", "monitoring", "feed_sources"),
    ("DNSBLOCK_SOURCES", "monitoring", "dnsblock_sources"),
    ("RECOVERY_DEDICATED_PORT", "recovery", "dedicated_port"),
    ("RECOVERY_WINDOW_SECONDS", "recovery", "window_seconds"),
    ("RECOVERY_TRY_PORT_22", "recovery", "try_port_22"),
)


_IFACE_RE = re.compile(r"[A-Za-z0-9._@:-]+")


def endpoint_ssh_closed(config: dict) -> bool:
    """M-D: True for an endpoint on a PUBLIC subnet whose ruleset would accept SSH from nowhere:
    no LAN-SSH rule (public lan_cidr), no trusted_hosts, no service port and no zone granting it."""
    def sec(name):
        return config.get(name) or {}
    if str(sec("machine").get("mode") or "").strip() != "endpoint":
        return False
    cidr = str(sec("network").get("lan_cidr") or "").strip()
    try:
        if ipaddress.ip_network(cidr, strict=False).is_private:
            return False
    except ValueError:
        return False
    ssh = str(sec("ports").get("ssh") or "").strip()
    if str(sec("network").get("trusted_hosts") or "").strip(" ,"):
        return False

    def grants(action: str) -> bool:
        if action.strip() == "all":
            return True
        return any(t.partition("/")[0] == ssh and t.partition("/")[2].lower() in ("", "tcp")
                   for t in action.replace(",", " ").split())

    ports = str(sec("network").get("service_ports") or "")
    if ports.strip() and ports.strip() != "all" and grants(ports):
        return False
    return not any(grants(str(spec).partition("->")[2]) for spec in sec("zones").values())


def validate_conf(config: dict[str, dict[str, str]]) -> tuple[list[str], list[str]]:
    """Type-check the machine.conf values that get spliced into the nft ruleset / machine.env (A1).

    Returns ``(errors, warnings)``. Errors are malformed values that would produce a broken or
    invalid ruleset (a bad CIDR, a non-numeric port, an over-long interface name) and should block
    ``generate``. Warnings are valid-but-dangerous values (a default-route LAN that opens the
    SSH/service accepts to the whole internet) — surfaced, not blocked. Empty/absent fields are
    fine (the templates and scripts fall back); only present values are checked."""
    errors: list[str] = []
    warnings: list[str] = []

    def _get(section: str, key: str) -> str:
        return (config.get(section, {}).get(key) or "").strip()

    mode = config.get("machine", {}).get("mode", "edge")
    if mode not in ("edge", "endpoint"):
        errors.append(f"[machine] mode={mode!r} — must be 'edge' or 'endpoint'")

    scope = _get("machine", "firewall_scope")
    if scope and scope not in ("exclusive", "cooperative"):
        errors.append(f"[machine] firewall_scope={scope!r} — must be 'exclusive' or 'cooperative'")

    ssh = _get("ports", "ssh")
    if ssh and not (ssh.isdigit() and 1 <= int(ssh) <= 65535):
        errors.append(f"[ports] ssh={ssh!r} — must be an integer 1–65535")

    wg_port = _get("network", "wg_server_listen_port")
    if wg_port and not (wg_port.isdigit() and 1 <= int(wg_port) <= 65535):
        errors.append(f"[network] wg_server_listen_port={wg_port!r} — must be an integer 1–65535")

    for key in ("lan_cidr", "zt_cidr", "wg_server_cidr"):
        val = _get("network", key)
        if not val:
            continue
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            errors.append(f"[network] {key}={val!r} — not a valid CIDR")
            continue
        if net.prefixlen == 0:
            warnings.append(f"[network] {key}={val} is a default route — the rules keyed on it "
                            "accept from the ENTIRE internet (e.g. SSH exposed world-wide)")

    for key in ("lan_ip", "gateway"):
        val = _get("network", key)
        if val:
            try:
                ipaddress.ip_address(val)
            except ValueError:
                errors.append(f"[network] {key}={val!r} — not a valid IP address")

    for part in (p.strip() for p in _get("network", "trusted_hosts").split(",") if p.strip()):
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError:
            errors.append(f"[network] trusted_hosts entry {part!r} — not a valid IP/CIDR")

    # trusted_proxies: CDN/reverse-proxy edge ranges never-blocked by the reconciler (H14). Same
    # comma/CIDR grammar as trusted_hosts; belt-only (never rendered into an nft set).
    for part in (p.strip() for p in _get("network", "trusted_proxies").split(",") if p.strip()):
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError:
            errors.append(f"[network] trusted_proxies entry {part!r} — not a valid IP/CIDR")

    # allowlist_extra: installation-specific never-block CIDRs (operator's own inbound peers). Same
    # comma/CIDR grammar as trusted_hosts; belt-only (never rendered into an nft set).
    for part in (p.strip() for p in _get("network", "allowlist_extra").split(",") if p.strip()):
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError:
            errors.append(f"[network] allowlist_extra entry {part!r} — not a valid IP/CIDR")

    # service_ports: `port` or `port/proto` (proto tcp|udp), comma/space-separated. Opens these to
    # LAN/overlay so a server can run bastion without its services being dropped.
    for tok in _get("network", "service_ports").replace(",", " ").split():
        port, sep, proto = tok.partition("/")
        if not (port.isdigit() and 1 <= int(port) <= 65535):
            errors.append(f"[network] service_ports entry {tok!r} — port must be an integer 1–65535")
        elif sep and proto.lower() not in ("tcp", "udp"):
            errors.append(f"[network] service_ports entry {tok!r} — proto must be tcp or udp")

    # [zones]: name = <source>[ to <dest>] -> <action>. source ∈ {any, IP/CIDR, iface:NAME,
    # iface:NAME+<CIDR>}; the `iface:NAME+<CIDR>` form (B9) pins BOTH the arrival interface and the
    # source network (restrict a network to one NIC). An optional `to <dest>` (IP/CIDR) pins the
    # destination; action ∈ {all, service_ports-style port list}. The general source->action
    # input-accept primitive — rendered inline (templates._render_zones), so a CIDR source needs no
    # named set (renders inline, so it needs no named set; trusted_hosts itself now carries
    # `flags interval`, H23). Malformed entries block generate.
    for name, raw in (config.get("zones") or {}).items():
        src_raw, sep, act_raw = str(raw).partition("->")
        source, action = src_raw.strip(), act_raw.strip()
        if not sep or not source or not action:
            errors.append(f"[zones] {name}={raw!r} — must be '<source> -> <action>'")
            continue
        src, _, dst = source.partition(" to ")
        src, dst = src.strip(), dst.strip()
        src_fam = None
        if src.startswith("iface:"):
            ifpart = src[len("iface:"):].strip()
            iface, plus, cidrpart = ifpart.partition("+")   # optional +<CIDR> (B9)
            iface, cidrpart = iface.strip(), cidrpart.strip()
            if not iface or len(iface) > 15 or not _IFACE_RE.fullmatch(iface):
                errors.append(f"[zones] {name} source {src!r} — not a valid interface name (<=15 chars)")
            if plus:                                         # combined 'iface:NAME+<CIDR>' — CIDR must be valid
                if not cidrpart:
                    errors.append(f"[zones] {name} source {src!r} — 'iface:NAME+<CIDR>' needs an IP/CIDR after '+'")
                else:
                    try:
                        src_fam = ipaddress.ip_network(cidrpart, strict=False).version
                    except ValueError:
                        errors.append(f"[zones] {name} source {src!r} — the part after '+' must be an IP/CIDR")
        elif src != "any":
            try:
                src_fam = ipaddress.ip_network(src, strict=False).version
            except ValueError:
                errors.append(f"[zones] {name} source {src!r} — must be 'any', an IP/CIDR, or 'iface:NAME'")
        if dst:
            try:
                dst_fam = ipaddress.ip_network(dst, strict=False).version
            except ValueError:
                errors.append(f"[zones] {name} destination {dst!r} — must be an IP/CIDR")
            else:
                if src_fam is not None and src_fam != dst_fam:
                    errors.append(f"[zones] {name} — source and destination must be the same IP "
                                  "family (both v4 or both v6)")
        if action != "all":
            toks = action.replace(",", " ").split()
            if not toks:
                errors.append(f"[zones] {name} action {action!r} — must be 'all' or a port list")
            for tok in toks:
                port, psep, proto = tok.partition("/")
                if not (port.isdigit() and 1 <= int(port) <= 65535):
                    errors.append(f"[zones] {name} action entry {tok!r} — port must be an integer 1–65535")
                elif psep and proto.lower() not in ("tcp", "udp"):
                    errors.append(f"[zones] {name} action entry {tok!r} — proto must be tcp or udp")

        # M-E ROOT 2: warn when a zone exposes SSH (or every port) to a PUBLIC or any-source. The
        # syntactic checks above never inspect reachability, so `zones add x 0.0.0.0/0 -> 22` (SSH open
        # to the internet) or removing your only admin zone lands silently. Advisory, not an error — a
        # public-IP VPS pinning a trusted public admin IP is legitimate (hard-refuse is deferred, M-D).
        # Reuse the source parse: an iface-only source is a local NIC (skip); a single pinned public
        # /32 (the jump-host pattern) stays quiet; only a public *subnet* (>1 host) or any/default-route
        # warns — that is the real "who can reach SSH" breadth axis.
        ssh_port = ssh or "22"
        eff_cidr, world_wide = None, (src == "any")
        if src.startswith("iface:"):
            _, plus, cpart = src[len("iface:"):].partition("+")
            if plus and cpart.strip():
                eff_cidr = cpart.strip()
        elif src != "any":
            eff_cidr = src
        is_public_subnet = False
        if eff_cidr:
            try:
                netw = ipaddress.ip_network(eff_cidr, strict=False)
                if netw.prefixlen == 0:
                    world_wide = True
                elif not netw.is_private and netw.num_addresses > 1:
                    is_public_subnet = True
            except ValueError:
                pass
        if world_wide or is_public_subnet:
            grants_all = action == "all"
            grants_ssh = grants_all or any(
                tok.partition("/")[0] == ssh_port and tok.partition("/")[2].lower() in ("", "tcp")
                for tok in action.replace(",", " ").split())
            if grants_ssh:
                who = "the ENTIRE internet" if world_wide else f"a public subnet ({eff_cidr})"
                what = "ALL listening services" if grants_all else f"SSH (tcp/{ssh_port})"
                warnings.append(f"[zones] {name} exposes {what} to {who} — confirm this is intended; "
                                f"pin the source to a trusted host/subnet if not")

    # [forwards]: name = <proto>/<wan_dport> -> <dest_ip>:<dest_dport> [via <iface>] [snat <ip>].
    # H27 EDGE ingress DNAT/port-forward primitive (templates._render_forwards). Structural guards
    # first (mirror the [zones] parse at the top of that loop), then per-field. A missing delimiter or
    # blank field would render an nft-fatal rule (`dnat to x:`, `iifname ""`) that fails the whole
    # ruleset load, so every one is a hard error that blocks generate.
    fwd_mode = _get("machine", "mode")
    forwards_sec = config.get("forwards") or {}
    if forwards_sec and fwd_mode and fwd_mode != "edge":
        warnings.append(f"[forwards] is edge-only — ignored in {fwd_mode} mode")
    for name, raw in forwards_sec.items():
        lhs, sep, rhs = str(raw).partition("->")
        if not sep or not lhs.strip() or not rhs.strip():
            errors.append(f"[forwards] {name}={raw!r} — must be "
                          "'<proto>/<port> -> <dest_ip>:<port> [via <iface>] [snat <ip>]'")
            continue
        proto, pslash, wan_dport = lhs.strip().partition("/")
        proto, wan_dport = proto.strip().lower(), wan_dport.strip()
        if not pslash or proto not in ("tcp", "udp"):
            errors.append(f"[forwards] {name} — must start with 'tcp/<port>' or 'udp/<port>'")
            continue
        if not (wan_dport.isdigit() and 1 <= int(wan_dport) <= 65535):
            errors.append(f"[forwards] {name} WAN port {wan_dport!r} — must be an integer 1–65535")
        toks = rhs.strip().split()
        dest = toks[0] if toks else ""
        via, snat, bad_tok = "", "", False
        i = 1
        while i < len(toks):
            if toks[i] == "via" and i + 1 < len(toks):
                via = toks[i + 1]; i += 2
            elif toks[i] == "snat" and i + 1 < len(toks):
                snat = toks[i + 1]; i += 2
            else:
                bad_tok = True; break
        if bad_tok:
            errors.append(f"[forwards] {name} — trailing tokens after the destination must be "
                          "'via <iface>' and/or 'snat <ip>'")
            continue
        dest_ip, dcolon, dest_dport = dest.rpartition(":")
        dest_ip, dest_dport = dest_ip.strip(), dest_dport.strip()
        if not dcolon or not dest_ip or not dest_dport:
            errors.append(f"[forwards] {name} destination {dest!r} — must be '<dest_ip>:<port>'")
            continue
        if not (dest_dport.isdigit() and 1 <= int(dest_dport) <= 65535):
            errors.append(f"[forwards] {name} destination port {dest_dport!r} — must be an integer 1–65535")
        try:
            dip = ipaddress.ip_address(dest_ip)
            if dip.version != 4:
                errors.append(f"[forwards] {name} destination {dest_ip!r} — must be an IPv4 address "
                              "(v6 forwards not supported yet)")
            elif dip.is_loopback or dip.is_unspecified or dip.is_multicast or dip.is_reserved:
                errors.append(f"[forwards] {name} destination {dest_ip!r} — must be a routable unicast "
                              "host (not loopback/any/multicast); a self/local dest routes to input and "
                              "the forward silently fails")
        except ValueError:
            errors.append(f"[forwards] {name} destination {dest_ip!r} — must be a valid IPv4 address")
        if via and (len(via) > 15 or not _IFACE_RE.fullmatch(via)):
            errors.append(f"[forwards] {name} via {via!r} — not a valid interface name (<=15 chars)")
        if snat:
            try:
                if ipaddress.ip_address(snat).version != 4:
                    errors.append(f"[forwards] {name} snat {snat!r} — must be an IPv4 address")
            except ValueError:
                errors.append(f"[forwards] {name} snat {snat!r} — must be a valid IPv4 address")
            if not via:
                errors.append(f"[forwards] {name} — 'snat' requires 'via <iface>' (the SNAT egress "
                              "interface); a snat with no via would render 'oifname \"\"' (nft-fatal)")
        # Admin-path hijack warning: a DNAT on the box's own SSH port runs in prerouting BEFORE input,
        # so it steals inbound WAN-side SSH from the box's sshd (the H25 deadman keys on that path).
        if wan_dport and ssh and wan_dport == ssh:
            warnings.append(f"[forwards] {name} captures the box's inbound SSH port (tcp/{ssh}) to "
                            f"{dest_ip or 'the target'} — confirm intended; it hijacks WAN-side SSH to the box")

    for key in ("lan", "wan", "zt_iface", "wg_vps_iface", "wg_server_iface"):
        val = _get("interfaces", key)
        if val and (len(val) > 15 or not _IFACE_RE.fullmatch(val)):
            errors.append(f"[interfaces] {key}={val!r} — not a valid interface name (<=15 chars)")

    ipv6_fwd = _get("network", "ipv6_forward")
    if ipv6_fwd and ipv6_fwd.lower() not in ("yes", "no"):
        errors.append(f"[network] ipv6_forward={ipv6_fwd!r} — must be 'yes' or 'no'")

    wg_wan = _get("network", "wg_server_wan")
    if wg_wan and wg_wan.lower() not in ("yes", "no"):
        errors.append(f"[network] wg_server_wan={wg_wan!r} — must be 'yes' or 'no'")

    prefer_v4 = _get("network", "prefer_ipv4")
    if prefer_v4:
        if prefer_v4.lower() not in ("off", "soft", "hard"):
            errors.append(f"[network] prefer_ipv4={prefer_v4!r} — must be 'off', 'soft', or 'hard'")
        elif prefer_v4.lower() != "off" and mode != "endpoint":
            warnings.append(f"[network] prefer_ipv4={prefer_v4} is endpoint-only (routers must not "
                            f"prefer IPv4) — ignored in {mode} mode")

    anti_spoof = _get("network", "anti_spoof")
    if anti_spoof:
        if anti_spoof.lower() not in ("off", "on", "strict"):
            errors.append(f"[network] anti_spoof={anti_spoof!r} — must be 'off', 'on', or 'strict'")
        elif anti_spoof.lower() != "off" and mode == "endpoint":
            warnings.append(f"[network] anti_spoof={anti_spoof} is edge-only (endpoints do not "
                            f"forward) — ignored in {mode} mode")

    # M-A: an endpoint with a WireGuard SERVER (peers dial in) opens its listen port to ANY source.
    # This is a supported config (a VPS relay), so it is a CAUTION, not "ignored" — the port IS
    # honoured. The footgun is reachability: if SSH is pinned to the WG subnet, a tunnel that can't
    # come up locks the operator out with console-only recovery.
    if _get("interfaces", "wg_server_iface") and mode == "endpoint":
        wg_port = _get("network", "wg_server_listen_port") or "51820"
        warnings.append(f"[interfaces] wg_server_iface is set on an endpoint (a WireGuard server): the "
                        f"firewall opens udp/{wg_port} to any source for peer handshakes — keep an SSH "
                        f"path independent of this tunnel (LAN / a trusted static IP / console), or a "
                        f"lockout is console-only to recover")

    relay_ep = _get("monitoring", "relay_endpoint")
    if relay_ep:
        try:
            ipaddress.ip_address(relay_ep)
        except ValueError:
            errors.append(f"[monitoring] relay_endpoint={relay_ep!r} — not a valid IP address")

    return errors, warnings


def conf_schema_version(config: dict[str, dict[str, str]]) -> int:
    """The machine.conf's declared schema version. Absent / unparseable = 0 (pre-versioning)."""
    try:
        return int(config.get("machine", {}).get("schema_version", "0") or "0")
    except (ValueError, TypeError):
        return 0


def _migrate_0_to_1(config: dict[str, dict[str, str]]) -> list[str]:
    """v0 -> v1: introduce the schema_version stamp itself. v1 is the baseline shape, so there are
    no key renames yet — future versions add their own _migrate_N_to_N+1 with the real rewrites."""
    config.setdefault("machine", {})["schema_version"] = "1"
    return ["stamped [machine] schema_version = 1"]


def _migrate_1_to_2(config: dict[str, dict[str, str]]) -> list[str]:
    """v1 -> v2: introduce [machine] firewall_scope (ownership mode). Default `exclusive` = the
    historical behavior (bastion owns the whole ruleset; the rendered preamble is `flush ruleset`).
    `cooperative` makes bastion manage only its own nft table (leaves libvirt/docker tables intact)."""
    config.setdefault("machine", {}).setdefault("firewall_scope", "exclusive")
    return ["set [machine] firewall_scope = exclusive (default — bastion owns the whole ruleset)"]


# Ordered forward migrations: _MIGRATIONS[N] upgrades a vN config to v(N+1), mutating it in place.
_MIGRATIONS = {0: _migrate_0_to_1, 1: _migrate_1_to_2}


def migrate_conf(config: dict[str, dict[str, str]]) -> tuple[dict[str, dict[str, str]], list[str], int]:
    """Carry a machine.conf forward to ``CONF_SCHEMA_VERSION``. Returns ``(new_config, changes,
    from_version)``; ``new_config`` is a copy (the input is never mutated). A config already current
    yields no changes. Each step runs in order so a multi-version jump applies every migration."""
    import copy
    out = copy.deepcopy(config)
    start = conf_schema_version(out)
    changes: list[str] = []
    v = start
    while v < CONF_SCHEMA_VERSION and v in _MIGRATIONS:
        changes += _MIGRATIONS[v](out)
        v += 1
    out.setdefault("machine", {})["schema_version"] = str(CONF_SCHEMA_VERSION)
    return out, changes, start


def _shell_quote(value: str) -> str:
    """Single-quote a value for safe shell sourcing."""
    return "'" + value.replace("'", "'\\''") + "'"


def render_machine_env(config: dict[str, dict[str, str]]) -> str:
    """Render the flat, shell-sourceable machine.env from a machine.conf dict.

    Missing keys render as empty (the scripts fall back). LAN_IP_CIDR is derived from
    lan_ip + the prefix length of lan_cidr.
    """
    lines = [
        "# bastion machine.env — generated by `bastion generate`. DO NOT EDIT.",
        "# Sourced by the operational shell scripts (edge-watchdog, lan-verify, etc.).",
    ]
    for env_var, section, key in ENV_MAP:
        value = config.get(section, {}).get(key, "")
        lines.append(f"{env_var}={_shell_quote(value)}")

    # Derived: LAN_IP_CIDR = lan_ip/<prefix-of-lan_cidr>
    lan_ip = config.get("network", {}).get("lan_ip", "")
    lan_cidr = config.get("network", {}).get("lan_cidr", "")
    lan_ip_cidr = ""
    if lan_ip and "/" in lan_cidr:
        lan_ip_cidr = f"{lan_ip}/{lan_cidr.split('/', 1)[1]}"
    lines.append(f"LAN_IP_CIDR={_shell_quote(lan_ip_cidr)}")

    # Derived: NFT_TABLE — the base table the reconciler writes managed sets into.
    # edge template defines `table inet edge`; endpoint defines `table inet bastion`.
    mode = config.get("machine", {}).get("mode", "edge")
    nft_table = "inet bastion" if mode == "endpoint" else "inet edge"
    lines.append(f"NFT_TABLE={_shell_quote(nft_table)}")

    # Mode signal — flowcheck (and other scripts) gate edge-only flows (relay tunnel, WG server,
    # local DNS chain) on this, so an endpoint never false-fails checks for subsystems it lacks
    # even if its conf still carries leftover edge values.
    lines.append(f"MODE={_shell_quote(mode)}")

    return "\n".join(lines) + "\n"
