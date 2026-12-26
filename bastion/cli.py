"""bastion CLI entry point.

Phase 2 implements `bastion generate [--check]`. Other subcommands arrive in later phases.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from . import templates, state
from . import layers as layermod
from .layers.base import Context, FirewallConflict
from .system import System

# Templates that are pure examples / have no managed destination — skipped by generate's
# write step (still placeholder-checked, since they simply contain none).
SKIP_WRITE = {"notify-alert.conf.example"}


def find_templates_dir(explicit: str | None = None) -> Path:
    """Locate the templates/ directory: explicit arg, $BASTION_TEMPLATES, the packaged
    bastion/templates (ships with the wheel), or a cwd fallback for dev checkouts."""
    if explicit:
        return Path(explicit)
    env = os.environ.get("BASTION_TEMPLATES")
    if env:
        return Path(env)
    for candidate in (Path(__file__).resolve().parent / "templates", Path.cwd() / "templates"):
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError("templates/ directory not found; pass --templates")


def iter_templates(templates_dir: Path):
    """Yield every regular file under templates/ (recursively), relative path + abs path."""
    for path in sorted(templates_dir.rglob("*")):
        if path.is_file():
            yield path.relative_to(templates_dir), path


def manifest_dest(rel: Path, mode: str, out_base: Path) -> Path | None:
    """Map a template relative path to its destination, or None if it isn't written.

    `out_base` is prepended (default '/'), so tests can redirect writes into a temp dir.
    The edge/endpoint nft template is selected by machine mode.
    """
    name = rel.as_posix()
    if name in SKIP_WRITE:
        return None
    mapping = {
        "dnsmasq.conf": "/etc/dnsmasq.conf",
        "unbound.conf": "/etc/unbound/unbound.conf",
        "backend.conf": "/etc/edge-ai/backend.conf",
        "intent.schema.json": "/etc/edge-ai/intent.schema.json",
        "policy.allowlist": "/etc/edge-reconciler/policy.allowlist",
    }
    if name == "nftables-edge.nft":
        return None if mode == "endpoint" else _join(out_base, "/etc/nftables.conf")
    if name == "nftables-endpoint.nft":
        return _join(out_base, "/etc/nftables.conf") if mode == "endpoint" else None
    if name == "sysctl-forward.conf":   # edge-only forwarding sysctl (L0); endpoints never forward
        return None if mode == "endpoint" else _join(out_base, "/etc/sysctl.d/99-bastion-forward.conf")
    if name.startswith("systemd/"):
        return _join(out_base, "/etc/systemd/system/" + rel.name)
    if name in mapping:
        return _join(out_base, mapping[name])
    return None  # unknown template — checked but not auto-written


def _join(out_base: Path, abs_path: str) -> Path:
    return out_base / abs_path.lstrip("/")


def active_template_rels(config: dict, mode: str) -> set[str]:
    """Template relpaths owned by the machine.conf's active layers (drives generate's scope so a
    partial profile never writes configs for layers it isn't installing — e.g. no dnsmasq.conf on
    an endpoint). Falls back to ALL layers when [machine] layers is unset."""
    declared = config.get("machine", {}).get("layers", "")
    ids = [l.strip() for l in declared.split(",") if l.strip()] or list(layermod.REGISTRY)
    rels: set[str] = set()
    for lid in ids:
        layer = layermod.get(lid)
        if layer:
            rels |= layer.owned_templates(mode)
    return rels


def _nft_syntax_check(text: str) -> tuple[bool, str | None]:
    """Parse-check a rendered nft ruleset with `nft -c` (no kernel commit), returning (ok, message).
    Prefers an unprivileged netns (`unshare -rn`) so it works without root. Only reports a FAILURE
    when the checker actually parsed our ruleset and rejected it (its error names the temp file);
    any environmental failure (no nft, userns disabled, no netlink) is a skip, so `generate --check`
    still runs on a toolless CI box rather than false-failing."""
    nft = shutil.which("nft")
    if not nft:
        return True, "skipped (nft not installed)"
    fd, path = tempfile.mkstemp(suffix=".nft")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        candidates = []
        if shutil.which("unshare"):
            candidates.append(["unshare", "-rn", nft, "-c", "-f", path])
        candidates.append([nft, "-c", "-f", path])
        for argv in candidates:
            p = subprocess.run(argv, capture_output=True, text=True)
            if p.returncode == 0:
                return True, None
            err = (p.stderr or p.stdout).strip()
            if path in err:                     # the checker parsed our ruleset and rejected it
                return False, err
            # else: environmental failure (userns/netlink) — fall through to the next candidate
        return True, "skipped (no usable nft checker / insufficient privilege)"
    finally:
        os.unlink(path)


def _should_daemon_reload(out_base: Path, units_written: bool, euid: int) -> bool:
    """W2: after `generate` rewrites unit files, systemd needs `daemon-reload` or it keeps running
    the old unit definitions (operators were left NeedDaemonReload=yes silently). Gate it HARD so
    generate stays side-effect-free everywhere it must be: reload only on a LIVE run to the real
    tree (out_base is /), as root, that actually wrote at least one unit file. A staged `--root`
    tree (out_base != /) or a non-root run must never touch systemd — cmd_switch (which calls
    generate then reloads separately) and the test suite rely on that."""
    return units_written and out_base == Path("/") and euid == 0


def _ssh_listening(port: str) -> bool:
    """Is something listening on this TCP port off-loopback? Unknown counts as yes (refuse)."""
    from .setup import detect
    proc = System().run("ss", "-tulnH")
    if proc.returncode != 0:
        return True
    return any(p == "tcp" and str(n) == port for p, n in detect.parse_listeners(proc.stdout))


def _ssh_lockout_refusal(config: dict) -> str | None:
    """M-D: the reason to refuse a ruleset that would cut off a running SSH server, else None."""
    if not state.endpoint_ssh_closed(config) or os.environ.get("BASTION_ALLOW_NO_SSH") == "1":
        return None
    port = str((config.get("ports") or {}).get("ssh") or "22").strip()
    if not _ssh_listening(port):
        return None
    return (f"refusing: this endpoint is on a public subnet, sshd is listening on tcp/{port}, and "
            "the ruleset would accept SSH from nowhere — applying it locks you out.\n"
            "  allow your admin address first (`--set trusted_hosts=<ip>` with setup, or "
            "`bastion zones add admin <ip> " + port + "`),\n"
            "  or set BASTION_ALLOW_NO_SSH=1 if you really want no SSH access.")


def cmd_generate(args: argparse.Namespace) -> int:
    templates_dir = find_templates_dir(args.templates)
    conf_path = state.find_conf(args.conf)
    config = state.load_conf(conf_path)
    mode = config.get("machine", {}).get("mode", "edge")
    active_rels = active_template_rels(config, mode)

    # A1: type-check the conf values that get spliced into the ruleset/machine.env. Errors (bad
    # CIDR, non-numeric port, ...) block generate; warnings (a default-route LAN) are advisory.
    errs, warns = state.validate_conf(config)
    for w in warns:
        print(f"generate: WARNING — {w}", file=sys.stderr)
    if errs:
        print(f"generate: invalid values in {conf_path}:", file=sys.stderr)
        for e in errs:
            print(f"  {e}", file=sys.stderr)
        return 1

    refusal = None if args.out else _ssh_lockout_refusal(config)   # staged --out loads nothing
    if refusal:
        print(f"generate: {refusal}", file=sys.stderr)
        return 1

    # Validate machine.env renders (always should; surfaces a malformed conf early).
    env_text = state.render_machine_env(config)

    # Check every ACTIVE-layer template resolves (a machine validates the configs it will write).
    problems: dict[str, list[str]] = {}
    n_active = 0
    for rel, abs_path in iter_templates(templates_dir):
        if rel.as_posix() not in active_rels:
            continue
        n_active += 1
        missing = templates.check_file(abs_path, config)
        if missing:
            problems[rel.as_posix()] = missing

    if problems:
        print(f"generate: unresolved placeholders against {conf_path}:", file=sys.stderr)
        for name, missing in sorted(problems.items()):
            print(f"  {name}: {', '.join(missing)}", file=sys.stderr)
        return 1

    # A1: parse-check the rendered base ruleset so a structurally invalid splice is caught HERE,
    # before it is written and (on a live run) loaded by nftables.service.
    nft_rel = "nftables-endpoint.nft" if mode == "endpoint" else "nftables-edge.nft"
    for rel, abs_path in iter_templates(templates_dir):
        if rel.as_posix() != nft_rel:
            continue
        ok, msg = _nft_syntax_check(templates.render_file(abs_path, config))
        if not ok:
            print(f"generate: rendered {nft_rel} failed `nft -c`:\n{msg}", file=sys.stderr)
            return 1
        break

    # L33: reject a rendered systemd unit whose dependency carries an EMPTY template instance
    # ("wg-quick@.service") — systemd resolves it to the referencing unit's own name and silently
    # orders against nothing. A provable-to-go-red guard over rendered output, so this class can't
    # ship silently again (generate-check on the example never exercises it — the example sets the
    # iface, so the empty instance only appears on a real blank-iface box).
    unit_problems: dict[str, list[str]] = {}
    for rel, abs_path in iter_templates(templates_dir):
        rp = rel.as_posix()
        if rp not in active_rels or not rp.startswith("systemd/"):
            continue
        offenders = templates.empty_instance_deps(templates.render_file(abs_path, config))
        if offenders:
            unit_problems[rp] = offenders
    if unit_problems:
        print("generate: rendered systemd unit(s) have an empty template instance in a dependency "
              "(would silently order against nothing):", file=sys.stderr)
        for name, offenders in sorted(unit_problems.items()):
            print(f"  {name}: {', '.join(offenders)}", file=sys.stderr)
        return 1

    if args.check:
        layers_desc = config.get("machine", {}).get("layers", "(all)")
        print(f"generate --check: OK — all placeholders in {n_active} active-layer templates "
              f"[{layers_desc}] resolve against {conf_path}")
        return 0

    # Write step — only active-layer templates.
    out_base = Path(args.out) if args.out else Path("/")
    written = []
    units_written = False
    for rel, abs_path in iter_templates(templates_dir):
        if rel.as_posix() not in active_rels:
            continue
        dest = manifest_dest(rel, mode, out_base)
        if dest is None:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(templates.render_file(abs_path, config))
        written.append(str(dest))
        if rel.as_posix().startswith("systemd/"):
            units_written = True

    env_dest = _join(out_base, "/etc/bastion/machine.env")
    env_dest.parent.mkdir(parents=True, exist_ok=True)
    env_dest.write_text(env_text)
    written.append(str(env_dest))

    print(f"generate: wrote {len(written)} file(s) (mode={mode}):")
    for w in written:
        print(f"  {w}")

    # W2: reload systemd only when we rewrote a unit on a live root run (see _should_daemon_reload).
    if _should_daemon_reload(out_base, units_written, os.geteuid()):
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        print("  (ran systemctl daemon-reload — unit files changed on disk)")
    return 0


def find_scripts_dir(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit)
    for candidate in (Path(__file__).resolve().parent / "scripts", Path.cwd() / "scripts"):
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent / "scripts"  # best effort; only needed for install


def _require_root(sys_, what: str, why: str = "") -> bool:
    """Single live-root gate (E5). An operation that touches the live system needs real root, but a
    staged ``--root`` tree never does. Returns True to proceed; else prints why and returns False.
    Replaces the five ad-hoc ``os.geteuid()!=0 and root==Path('/')`` checks scattered across the CLI;
    uses the System.is_live / is_root properties that already exist for exactly this."""
    if sys_.is_live and not sys_.is_root:
        tail = f" — {why}" if why else ""
        print(f"{what} needs root — run with sudo (or use --root for a staged tree){tail}",
              file=sys.stderr)
        return False
    return True


def build_context(args: argparse.Namespace) -> Context:
    """Assemble the layer Context. machine.conf is optional (a fresh system has none)."""
    try:
        config = state.load_conf(state.find_conf(getattr(args, "conf", None)))
    except FileNotFoundError:
        config = {}
    root = Path(getattr(args, "root", None) or "/")
    return Context(
        system=System(root=root),
        config=config,
        templates_dir=find_templates_dir(getattr(args, "templates", None)),
        scripts_dir=find_scripts_dir(getattr(args, "scripts", None)),
    )


def _print_status_doc(ly: dict, show_health: bool) -> None:
    """Render a layer entry from the world-state document (E6: status renders FROM `bastion state`,
    so it can never disagree with the TUI / `state --json` about the same layer)."""
    inst = "yes" if ly["installed"] else "no"
    act = "yes" if ly["active"] else "no"
    print(f"  {ly['name']:<4} {ly['title']:<10} installed: {inst:<4} active: {act}")
    if ly["detail"]:
        print(f"       {ly['detail']}")
    if show_health:
        for chk in ly["checks"]:
            mark = "????" if chk["unknown"] else ("OK  " if chk["ok"] else "FAIL")
            print(f"       [{mark}] {chk['name']}" + (f" — {chk['detail']}" if chk["detail"] else ""))


_STATUS_KEYS = ("schema_version", "mode", "root", "table", "firewall", "layers")


def cmd_status(args: argparse.Namespace) -> int:
    from . import worldstate
    ctx = build_context(args)
    doc = worldstate.gather_state(ctx)          # the one canonical probe — status renders FROM it
    if getattr(args, "json", False):
        import json as _json
        print(_json.dumps({k: doc[k] for k in _STATUS_KEYS}, indent=2, default=str))
        return 0
    _hint = " — run `bastion setup` to configure" if doc["mode"] == "unset" else ""
    print(f"bastion status (mode={doc['mode']}, root={doc['root']}){_hint}")
    any_installed = False
    for ly in doc["layers"]:
        any_installed = any_installed or ly["installed"]
        _print_status_doc(ly, args.health)
    if not any_installed:
        print("  (no layers installed yet — run `bastion setup`)")
    return 0


def _install_layer_packages(ctx: Context, layer) -> None:
    """Install a layer's package dependencies before its install() runs (Option 1: layer install
    is self-sufficient — no separate manual pacman step). Reuses pkg.py: resolvable packages are
    installed idempotently (`pacman -S --needed`); packages the manager can't resolve (e.g.
    crowdsec, AUR-only on Arch) are surfaced as an operator prerequisite, non-fatal — the layer's
    own install() then warns about the still-missing binary. Staged/dry roots print the command
    but install nothing (pkg.install is no-op when not live). The wizard's batch equivalent
    (setup step 7) is a deferred follow-on built on top of this."""
    from .setup import pkg as pkgmod
    pkgs = list(getattr(layer, "packages", ()))
    if not pkgs:
        return
    mgr = pkgmod.detect_manager(ctx.system, ctx.config.get("machine", {}).get("distro"))
    if mgr is None:
        unsupported = pkgmod.unsupported_present(ctx.system)
        if unsupported:
            print(f"  {layer.name}: {unsupported} is detected but not yet supported by bastion "
                  "(supported: Arch/pacman, Debian-Ubuntu/apt, Fedora-RHEL/dnf) — install these "
                  f"manually, then re-run: {', '.join(pkgs)}")
        else:
            print(f"  {layer.name}: no supported package manager detected — ensure installed: "
                  f"{', '.join(pkgs)}")
        return
    mgr.refresh(ctx.system)        # sync the package DB once per run (no-op if already synced)
    res = mgr.install(ctx.system, pkgs)
    if not res.command and not res.unavailable:
        print(f"  {layer.name}: packages already present ({', '.join(pkgs)})")
    elif res.ran:
        ok = "OK" if res.returncode == 0 else f"FAILED (rc={res.returncode})"
        print(f"  {layer.name}: installed via {mgr.name} [{ok}]: {' '.join(res.command)}")
    elif res.command:
        print(f"  {layer.name}: would install via {mgr.name}: {' '.join(res.command)} "
              "(not live — staged)")
    if res.unavailable:
        print(f"  {layer.name}: {mgr.unavailable_hint(res.unavailable)}")


def cmd_layer(args: argparse.Namespace) -> int:
    ctx = build_context(args)
    layer = layermod.get(args.name)
    if layer is None:
        print(f"unknown layer: {args.name} (known: {', '.join(layermod.REGISTRY)})", file=sys.stderr)
        return 2
    if args.action == "status":
        from . import worldstate
        _print_status_doc(worldstate.layer_entry(ctx, layer), True)
        return 0
    if args.action in ("enable", "disable"):
        return _layer_scope(args, ctx, layer, enable=(args.action == "enable"))
    if args.action in ("install", "uninstall"):
        if not _require_root(ctx.system, f"layer {args.action}"):
            return 1
        if not getattr(args, "force", False):
            blocked = _prerequisite_block(ctx, layer, args.action)
            if blocked:
                print(f"{args.name}: ABORT — {blocked} (use --force to override)", file=sys.stderr)
                return 1
        if args.action == "install":
            _install_layer_packages(ctx, layer)
        try:
            getattr(layer, args.action)(ctx)
        except FirewallConflict as exc:
            print(f"{args.name}: ABORT — {exc}", file=sys.stderr)
            return 1
        return 0
    return 2


def _layer_scope(args: argparse.Namespace, ctx: Context, layer, *, enable: bool) -> int:
    """`layer enable/disable`: install/uninstall the layer (reusing the existing prereq + reverse-dep
    guards + root checks), THEN record it in [machine] layers so the config reflects reality. The
    install/uninstall runs FIRST so a blocked/failed op never leaves a layers list that lies."""
    from . import configspec
    conf_path = configspec.resolve_conf_path(getattr(args, "conf", None), getattr(args, "root", None))
    # point the install/uninstall at the resolved conf so a staged --root tree renders against the
    # staged machine.conf (cmd_layer's build_context uses find_conf, which doesn't root-prefix).
    args.conf = str(conf_path)
    args.action = "install" if enable else "uninstall"
    rc = cmd_layer(args)
    if rc != 0:
        return rc
    try:
        config = state.load_conf(conf_path)
    except FileNotFoundError:
        print(f"layer {'enabled' if enable else 'disabled'}, but no machine.conf to record it in "
              f"({conf_path})", file=sys.stderr)
        return 0
    cur = [l.strip() for l in config.get("machine", {}).get("layers", "").split(",") if l.strip()]
    if enable and layer.name not in cur:
        cur.append(layer.name)
    if (not enable) and layer.name in cur:
        cur.remove(layer.name)
    ordered = ",".join(lid for lid in (f"l{i}" for i in range(7)) if lid in cur)
    config.setdefault("machine", {})["layers"] = ordered
    state.write_conf(config, conf_path)
    print(f"machine.conf [machine] layers = {ordered}")
    return 0


def _trust_mutate(args: argparse.Namespace, *, add: bool) -> int:
    """`bastion allow/deny <ip>` — add/remove a trusted host. `--list` (or no value) shows current."""
    from . import configspec as cfg
    setting = cfg.get("network.trusted_hosts")
    config = _config_load_soft(args)
    current = cfg.current_value(config, setting)
    if getattr(args, "list", False) or not getattr(args, "value", None):
        print(current or "(none)")
        return 0
    new = cfg.list_add(current, args.value, ",") if add else cfg.list_remove(current, args.value, ",")
    if new == current:
        print(f"{args.value} is {'already trusted' if add else 'not in trusted_hosts'} — no change")
        return 0
    return cfg.apply_change("network.trusted_hosts", new, conf=getattr(args, "conf", None),
                            root=getattr(args, "root", None), assume_yes=True).rc


def cmd_dns(args: argparse.Namespace) -> int:
    """`bastion dns upstream [<value>]` — view/change the DNS upstream resolver."""
    from . import configspec as cfg
    setting = cfg.get("network.dns_upstream")
    if not getattr(args, "value", None):
        print(cfg.current_value(_config_load_soft(args), setting) or "(unset)")
        return 0
    return cfg.apply_change("network.dns_upstream", args.value, conf=getattr(args, "conf", None),
                            root=getattr(args, "root", None), assume_yes=True).rc


def cmd_feeds(args: argparse.Namespace) -> int:
    """`bastion feeds list|add|remove [<url>]` — manage the IP-blocklist feed URLs edge-feed-fetch
    pulls (the IP-path twin of `bastion dnsblock`)."""
    from . import configspec as cfg
    setting = cfg.get("monitoring.feed_sources")
    current = cfg.current_value(_config_load_soft(args), setting)
    if args.op == "list":
        print(current or "(none — using the built-in defaults)")
        return 0
    if not args.url:
        print(f"usage: bastion feeds {args.op} <url>", file=sys.stderr)
        return 1
    new = cfg.list_add(current, args.url, " ") if args.op == "add" else cfg.list_remove(current, args.url, " ")
    if new == current:
        print(f"{args.url} is {'already a source' if args.op == 'add' else 'not a source'} — no change")
        return 0
    rc = cfg.apply_change("monitoring.feed_sources", new, conf=getattr(args, "conf", None),
                          root=getattr(args, "root", None), assume_yes=True).rc
    if rc == 0:
        print("  run `bastion update feeds` to fetch the new list now")
    return rc


def _render_nft(config: dict, templates_dir: Path, mode: str) -> str:
    """Render the mode's nft ruleset from a config dict — pure, no writes, no `nft` load (so the
    preview never violates the reconciler-is-sole-writer Commandment). Returns "" if the template
    can't be found/rendered (preview degrades to empty rather than crashing the command)."""
    nft_rel = "nftables-endpoint.nft" if mode == "endpoint" else "nftables-edge.nft"
    try:
        for rel, abs_path in iter_templates(templates_dir):
            if rel.as_posix() == nft_rel:
                return templates.render_file(abs_path, config)
    except Exception:  # noqa: BLE001 — a preview must never break the apply
        return ""
    return ""


def _rule_delta(old_text: str, new_text: str) -> tuple[list[str], list[str]]:
    """(added, removed) non-blank rule lines between two rendered nft files, as an order-insensitive
    multiset diff. Blank lines are dropped so the 8-space empty-`[zones]` placeholder never shows as a
    spurious removal, and reordering never registers as a change — only real +/- rules do."""
    from collections import Counter
    def rules(t: str) -> Counter:
        return Counter(ln.rstrip() for ln in t.splitlines() if ln.strip())
    oc, nc = rules(old_text), rules(new_text)
    return sorted((nc - oc).elements()), sorted((oc - nc).elements())


def _apply_section_edit(args: argparse.Namespace, old_config: dict, config: dict,
                        conf_path: Path) -> int:
    """Shared safe-apply envelope for the dynamic-section verbs (`bastion zones` / `bastion forwards`).

    The caller loads the conf, mutates the section, and passes the before/after configs. This then:
    validate the mutated conf (refuse on error, print warnings); preview the exact +/- nft rule delta
    (pure render + text diff, no live touch); a live clobber gate (if the running kernel already
    diverges from /etc/nftables.conf, the regen+reload would flush those rules — warn and, on a
    non-interactive run, refuse unless --yes); honor --dry-run; then write + regen/reload
    (apply_firewall_change) + a post-apply verify that the kernel now matches disk. Extracted verbatim
    from cmd_zones so both section verbs share one audited apply path."""
    from . import configspec as cfg
    errs, warns = state.validate_conf(config)
    if errs:
        print("refused — the change would make machine.conf invalid:", file=sys.stderr)
        for e in errs:
            print(f"  {e}", file=sys.stderr)
        return 1
    for w in warns:
        print(f"  WARNING: {w}")
    # M-D, before anything is written (generate would refuse too, but only after machine.conf).
    refusal = None if getattr(args, "root", None) else _ssh_lockout_refusal(config)
    if refusal:
        print(refusal, file=sys.stderr)
        return 1

    dry_run = getattr(args, "dry_run", False)
    assume_yes = getattr(args, "yes", False)
    templates_dir = find_templates_dir(getattr(args, "templates", None))
    mode = config.get("machine", {}).get("mode", "edge")

    # (1) Preview the exact rule delta (pure render + diff — no live touch).
    added, removed = _rule_delta(_render_nft(old_config, templates_dir, mode),
                                 _render_nft(config, templates_dir, mode))
    if added or removed:
        print("  ruleset delta:")
        for r in added:
            print(f"    + {r.strip()}")
        for r in removed:
            print(f"    - {r.strip()}")
    else:
        print("  ruleset delta: (none — no change to the rendered ruleset)")

    # (2) Clobber gate — is the live kernel already out of sync with /etc/nftables.conf? Reuses the H6
    #     differential-canonicalization check. None off-live/--root or when undeterminable.
    ctx = build_context(args)
    try:
        stale = _ruleset_stale(ctx)
    except Exception:  # noqa: BLE001 — triage must never crash the command
        stale = None
    clobber = bool(stale and stale[0])
    if clobber:
        print(f"  ⚠ live kernel ruleset differs from /etc/nftables.conf ({stale[1]}) — the reload "
              f"will DISCARD those live-only rules (inspect with `bastion doctor`).", file=sys.stderr)

    if dry_run:
        print("  --dry-run: machine.conf NOT written, firewall NOT reloaded.")
        return 0

    # (3) Confirm gate — only a pending clobber blocks; a clean box applies with zero friction.
    if clobber and not assume_yes:
        if sys.stdin.isatty():
            if input("  apply anyway and discard those live-only rules? type 'yes': ").strip() != "yes":
                print("aborted — nothing changed.")
                return 1
        else:
            print("refusing to clobber live-only rules on a non-interactive run — re-run with --yes "
                  "to proceed, or reconcile first (`bastion doctor`).", file=sys.stderr)
            return 1

    state.write_conf(config, conf_path)
    print(f"wrote {conf_path}")
    rc = cfg.apply_firewall_change(conf_path, getattr(args, "root", None))
    if rc != 0:
        return rc

    # (4) Post-apply verify (live) — the kernel should now match disk.
    if ctx.system.is_live:
        try:
            post = _ruleset_stale(build_context(args))
        except Exception:  # noqa: BLE001
            post = None
        if post and post[0]:
            print(f"  ⚠ post-apply: live kernel still differs from /etc/nftables.conf ({post[1]}) — "
                  f"the reload may not have fully applied; check `bastion doctor`.", file=sys.stderr)
        elif post is not None:
            print("  verified: live kernel now matches /etc/nftables.conf.")
    return rc


def cmd_zones(args: argparse.Namespace) -> int:
    """`bastion zones list|add <name> <source> <all|ports...>|remove <name> [--dry-run] [--yes]` —
    manage the dynamic [zones] source->action input-accept primitive. A zone is `name = <source> ->
    <action>` where source is `any` / an IP-or-CIDR / `iface:NAME` / `iface:NAME+<CIDR>` (pin a network
    to one NIC) and action is `all` or a port list.

    M-E safe-apply envelope: (1) show the exact +/- nft rule delta this change produces; (2) a live
    clobber gate — if the running kernel already diverges from /etc/nftables.conf (unmanaged/hand
    rules), the regen+reload would silently flush them, so warn and (non-interactive) refuse unless
    --yes; (3) --dry-run previews everything and writes/reloads nothing; (4) after a live apply,
    re-check that the kernel now matches disk. The preview is a pure template render + text diff — it
    never loads nft; the only live load stays the existing reconciler/reload path."""
    from . import configspec as cfg
    conf_path = cfg.resolve_conf_path(getattr(args, "conf", None), getattr(args, "root", None))
    try:
        config = state.load_conf(conf_path)
    except FileNotFoundError:
        print(f"no machine.conf at {conf_path} — run `bastion setup` first", file=sys.stderr)
        return 1
    import copy as _copy
    old_config = _copy.deepcopy(config)
    zones = config.get("zones") or {}

    if args.op == "list":
        if not zones:
            print("(no zones defined)")
        for name, spec in zones.items():
            print(f"{name} = {spec}")
        return 0

    if not args.name:
        print(f"usage: bastion zones {args.op} <name> ...", file=sys.stderr)
        return 1

    if args.op == "remove":
        if args.name not in zones:
            print(f"{args.name} is not a defined zone — no change")
            return 0
        del config["zones"][args.name]
        if not config["zones"]:
            del config["zones"]
    else:  # add
        if not args.source or not args.action:
            print("usage: bastion zones add <name> <source> <all|ports...>", file=sys.stderr)
            return 1
        config.setdefault("zones", {})[args.name] = f"{args.source} -> {' '.join(args.action)}"

    return _apply_section_edit(args, old_config, config, conf_path)


def cmd_forwards(args: argparse.Namespace) -> int:
    """`bastion forwards list|add <name> <proto/port> <dest_ip:port> [--via IFACE] [--snat IP]|remove
    <name> [--dry-run] [--yes]` — manage the dynamic [forwards] ingress DNAT/port-forward primitive
    (H27, edge only). A forward is `name = <proto>/<wan_dport> -> <dest_ip>:<dest_dport> [via <iface>]
    [snat <ip>]`: a WAN dport DNAT'd to an internal/mesh host, optionally source-rewritten (fixed SNAT
    for a mesh/overlay egress). Shares the zones safe-apply envelope (`_apply_section_edit`): rule
    delta preview, live-clobber gate, --dry-run, post-apply verify. The `via`/`snat` modifiers are
    flags (not positional) so argv order is unambiguous; the stored machine.conf value is the canonical
    ` -> ` / ` via ` / ` snat ` string."""
    from . import configspec as cfg
    conf_path = cfg.resolve_conf_path(getattr(args, "conf", None), getattr(args, "root", None))
    try:
        config = state.load_conf(conf_path)
    except FileNotFoundError:
        print(f"no machine.conf at {conf_path} — run `bastion setup` first", file=sys.stderr)
        return 1
    import copy as _copy
    old_config = _copy.deepcopy(config)
    forwards = config.get("forwards") or {}

    if args.op == "list":
        if not forwards:
            print("(no forwards defined)")
        for name, spec in forwards.items():
            print(f"{name} = {spec}")
        return 0

    if not args.name:
        print(f"usage: bastion forwards {args.op} <name> ...", file=sys.stderr)
        return 1

    if args.op == "remove":
        if args.name not in forwards:
            print(f"{args.name} is not a defined forward — no change")
            return 0
        del config["forwards"][args.name]
        if not config["forwards"]:
            del config["forwards"]
    else:  # add
        if not args.portspec or not args.dest:
            print("usage: bastion forwards add <name> <proto/port> <dest_ip:port> "
                  "[--via IFACE] [--snat IP]", file=sys.stderr)
            return 1
        value = f"{args.portspec} -> {args.dest}"
        if getattr(args, "via", None):
            value += f" via {args.via}"
        if getattr(args, "snat", None):
            value += f" snat {args.snat}"
        config.setdefault("forwards", {})[args.name] = value

    return _apply_section_edit(args, old_config, config, conf_path)


def cmd_dnsblock(args: argparse.Namespace) -> int:
    """`bastion dnsblock list|add|remove [<url>]` — manage DNS blocklist feed sources."""
    from . import configspec as cfg
    setting = cfg.get("monitoring.dnsblock_sources")
    current = cfg.current_value(_config_load_soft(args), setting)
    if args.op == "list":
        print(current or "(none — using the built-in default)")
        return 0
    if not args.url:
        print(f"usage: bastion dnsblock {args.op} <url>", file=sys.stderr)
        return 1
    new = cfg.list_add(current, args.url, " ") if args.op == "add" else cfg.list_remove(current, args.url, " ")
    if new == current:
        print(f"{args.url} is {'already a source' if args.op == 'add' else 'not a source'} — no change")
        return 0
    rc = cfg.apply_change("monitoring.dnsblock_sources", new, conf=getattr(args, "conf", None),
                          root=getattr(args, "root", None), assume_yes=True).rc
    if rc == 0:
        print("  run `bastion update dnsblock` to fetch the new list now")
    return rc


def _prerequisite_block(ctx: Context, layer, action: str) -> str | None:
    """Enforce the layer dependency graph declared in each Layer.prerequisites. Returns a reason
    string if the action must be blocked, else None.

    - install: every prerequisite layer must already be installed (e.g. L3 needs L0+L1). Installing
      a layer whose base table / feeds are absent leaves it half-wired.
    - uninstall: no STILL-INSTALLED layer may depend on this one. Without this, `uninstall l0`
      deletes the base nft table (taking L1/L2/L3's sets with it) AND removes bastion-recovery +
      the kill switch while the dependent services keep running — Commandment 'recovery always in
      L0' / 'kill switch always present'. Tear down in reverse order (l6..l0) and this passes."""
    try:
        if action == "install":
            missing = [p for p in layer.prerequisites
                       if not (layermod.get(p) and layermod.get(p).status(ctx).installed)]
            if missing:
                return (f"requires {', '.join(missing)} installed first "
                        f"(prerequisites: {', '.join(layer.prerequisites)})")
        else:  # uninstall — reverse-dependency check
            dependents = [other.name for other in layermod.all_layers()
                          if layer.name in getattr(other, "prerequisites", ())
                          and other.status(ctx).installed]
            if dependents:
                return (f"still required by installed layer(s) {', '.join(dependents)} — "
                        f"uninstall them first (reverse order)")
    except Exception as exc:  # a status probe failing must not wedge the command
        print(f"warning: prerequisite check incomplete ({exc})", file=sys.stderr)
    return None


def cmd_firewall(args: argparse.Namespace) -> int:
    ctx = build_context(args)
    sys_ = ctx.system
    conf = str(sys_.path("/etc/nftables.conf"))
    if args.action == "reload":
        if not sys_.exists("/etc/nftables.conf"):
            print(f"no ruleset at {conf} — run `bastion generate` / `bastion setup` first", file=sys.stderr)
            return 1
        if sys_.run("nft", "-c", "-f", conf).returncode != 0:
            print("firewall reload: validation (`nft -c`) FAILED — not applied", file=sys.stderr)
            return 1
        # Hard-warn if exclusive scope will flush a co-resident manager's tables before we reload.
        from .layers.base import warn_if_exclusive_flush
        warn_if_exclusive_flush(sys_, ctx.config.get("machine", {}).get("firewall_scope", "exclusive"))
        rc = sys_.run("nft", "-f", conf, capture=False).returncode
        print("firewall reloaded" if rc == 0 else "firewall reload FAILED")
        return rc
    if args.action == "status":
        family, table = ("inet", "bastion") if ctx.mode == "endpoint" else ("inet", "edge")
        res = sys_.run("nft", "list", "table", family, table)
        if res.returncode != 0:
            print(f"firewall: base table {family} {table} not loaded (or need root)")
            return 1
        tables = sys_.run("nft", "list", "tables")
        print(tables.stdout.rstrip() or "(no tables)")
        sets = [ln for ln in res.stdout.splitlines() if "\tset " in ln or ln.strip().startswith("set ")]
        print(f"base table {family} {table}: loaded, {len(sets)} set(s)")
        return 0
    return 2


def cmd_prefer_ipv4_apply(args: argparse.Namespace) -> int:
    """Re-apply the endpoint `[network] prefer_ipv4` artifacts (M12) after a `config set` — write or
    tear down /etc/gai.conf (+ the disable_ipv6 sysctl) to match the new value. No-op in edge mode
    (the setting is endpoint-only). The write/remove logic is owned by L0 so this stays a thin shim."""
    from .layers.l0_core import L0Core
    ctx = build_context(args)
    if ctx.mode != "endpoint":
        return 0
    L0Core()._apply_prefer_ipv4(ctx)
    return 0


# `bastion ai <action>` maps to edge-ctl, the L3 operator kill switch (Commandment #6). edge-ctl
# is the implementation (it enforces root and does the nft flush / spool clear / timer toggle); this
# surfaces the human kill switch on the top-level CLI, as the docs and L3 install message promise.
# proposals = list the human-review queue (propose_base_change); accept/reject <id> resolve one;
# rollback <id> = undo one audit record's applied elements. edge-ctl self-elevates (`sudo -n`) for
# every subcommand, so all of these need root regardless.
_AI_ACTIONS = {"enable": "ai-enable", "disable": "ai-disable", "panic": "panic", "status": "status",
               "proposals": "proposals", "rollback": "rollback", "accept": "accept", "reject": "reject"}
_AI_ID_ACTIONS = {"rollback", "accept", "reject"}   # take a trailing <id>


def cmd_ai(args: argparse.Namespace) -> int:
    # Config verbs (E7) route to the config engine, not edge-ctl — they edit machine.conf + re-arm,
    # and don't require edge-ctl to be installed.
    if args.action in ("set-interval", "set-depth"):
        from . import configspec as cfg
        key = "ai.timer_interval" if args.action == "set-interval" else "ai.depth"
        val = getattr(args, "id", None)
        if not val:
            print(f"usage: bastion ai {args.action} <value>", file=sys.stderr)
            return 1
        return cfg.apply_change(key, val, conf=getattr(args, "conf", None),
                                root=getattr(args, "root", None), advanced=True, assume_yes=True).rc
    ctx = build_context(args)
    sys_ = ctx.system
    if not sys_.exists(f"{ctx.sbin_dir}/edge-ctl"):
        print("bastion ai: edge-ctl not installed — run `bastion layer install l3` first",
              file=sys.stderr)
        return 1
    if not _require_root(sys_, "bastion ai", "the kill switch toggles units and flushes nft sets"):
        return 1
    edge_ctl = str(sys_.path(f"{ctx.sbin_dir}/edge-ctl"))
    argv = [edge_ctl, _AI_ACTIONS[args.action]]
    if args.action in _AI_ID_ACTIONS:
        if not getattr(args, "id", None):
            print(f"bastion ai {args.action} needs an id: `bastion ai {args.action} <id>` "
                  "(see ids in `bastion ai proposals` / the reconciler audit log)", file=sys.stderr)
            return 1
        argv.append(args.id)
    return sys_.run(*argv, capture=False).returncode


def cmd_check(args: argparse.Namespace) -> int:
    """Run connectivity/flow checks (§10 verify; founding-doc `bastion check`). Thin wrapper over
    the read-only L6 scripts: `flowcheck` (egress/DNS/relay flows) and `lan-verify` (LAN-client
    forward-path via conntrack). `--lan` runs only lan-verify; `--full` runs both. Read-only, so
    no root requirement — though some optional sub-checks (`sudo -n wg …`) need it to report."""
    ctx = build_context(args)
    sys_ = ctx.system
    if args.lan:
        targets = ["lan-verify"]
    elif args.full:
        targets = ["flowcheck", "lan-verify"]
    else:
        targets = ["flowcheck"]
    rc_total = 0
    for name in targets:
        rel = f"{ctx.sbin_dir}/{name}"
        if not sys_.exists(rel):
            print(f"bastion check: {name} not installed — run `bastion layer install l6` first",
                  file=sys.stderr)
            rc_total = rc_total or 1
            continue
        rc = sys_.run(str(sys_.path(rel)), capture=False).returncode
        rc_total = rc_total or rc
    return rc_total


# --- A1: thin top-level wrappers over the operational scripts (founding-doc §9). The capability
#     lives in the script; these just surface it on the unified `bastion` CLI so an operator never
#     has to remember `net-snapshot`/`net-rollback`/`net-confirm`/`bastion-recovery` by name. ---
def _run_sbin(ctx: Context, name: str, *args: str, need_root: bool = True) -> int:
    sys_ = ctx.system
    rel = f"{ctx.sbin_dir}/{name}"
    if not sys_.exists(rel):
        print(f"bastion: {name} not installed — install the layer that ships it first "
              "(e.g. L6 for the net-* tools, L0 for bastion-recovery)", file=sys.stderr)
        return 1
    if need_root and not _require_root(sys_, f"bastion {name.replace('bastion-', '')}"):
        return 1
    return sys_.run(str(sys_.path(rel)), *args, capture=False).returncode


# --- D4: first-class named snapshots. net-snapshot/net-rollback operate on a single canonical
#     blob (/var/lib/net-safe/snapshot — the watchdog's auto slot); naming is a save/restore layer
#     on top so an operator can keep several known-good points and roll back to one by name. ---
_NET_SAFE = "/var/lib/net-safe"
_SNAP_CANON = f"{_NET_SAFE}/snapshot"        # the canonical/auto slot net-snapshot+watchdog use
_SNAP_NAMED = f"{_NET_SAFE}/snapshots"       # /<name> — named copies
_SNAP_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _valid_snapshot_name(name: str) -> bool:
    return bool(_SNAP_NAME_RE.fullmatch(name))


def _save_named_snapshot(sys_: System, name: str) -> bool:
    """Copy the canonical slot to snapshots/<name>. False if there's nothing to copy."""
    canon = sys_.path(_SNAP_CANON)
    if not canon.exists():
        return False
    dest = sys_.path(f"{_SNAP_NAMED}/{name}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(canon, dest)
    return True


def _restore_named_snapshot(sys_: System, name: str) -> bool:
    """Copy snapshots/<name> over the canonical slot so net-rollback restores from it. False if
    the named snapshot doesn't exist."""
    src = sys_.path(f"{_SNAP_NAMED}/{name}")
    if not src.exists():
        return False
    canon = sys_.path(_SNAP_CANON)
    if canon.exists():
        shutil.rmtree(canon)
    canon.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, canon)
    return True


def _snapshot_taken_at(d: Path) -> str:
    f = d / "taken-at"
    return f.read_text().strip() if f.exists() else "?"


_RESERVED_SNAPSHOT_NAMES = ("current", "auto")   # labels for the auto slot — not nameable


def cmd_snapshot(args: argparse.Namespace) -> int:
    """Capture known-good network/firewall state (net-snapshot). Without --name, refresh the AUTO
    slot (the rollback target the watchdog maintains). With --name, capture straight into that named
    slot — the auto slot is left untouched (F10: a named snapshot must never clobber the rollback
    target)."""
    ctx = build_context(args)
    sys_ = ctx.system
    name = getattr(args, "name", None)
    if not name:
        return _run_sbin(ctx, "net-snapshot")        # auto slot (root-enforced)
    if name in _RESERVED_SNAPSHOT_NAMES:
        print(f"bastion snapshot: {name!r} is reserved for the auto slot — pick another name "
              "(or `bastion snapshot` with no --name to refresh the auto slot)", file=sys.stderr)
        return 1
    if not _valid_snapshot_name(name):
        print(f"bastion snapshot: invalid name {name!r} (letters/digits/._- , up to 64 chars)",
              file=sys.stderr)
        return 1
    # Capture DIRECTLY into the named slot — net-snapshot takes the target dir as $1, so the auto
    # slot (/var/lib/net-safe/snapshot) is never refreshed/overwritten by a named capture.
    rc = _run_sbin(ctx, "net-snapshot", str(sys_.path(f"{_SNAP_NAMED}/{name}")))
    if rc == 0:
        print(f"bastion snapshot: saved named snapshot '{name}' -> {_SNAP_NAMED}/{name}")
    return rc


def cmd_snapshots(args: argparse.Namespace) -> int:
    """List the canonical (auto) snapshot and any named snapshots with their capture time."""
    sys_ = build_context(args).system
    canon = sys_.path(_SNAP_CANON)
    print("bastion snapshots:")
    print(f"  {'current (auto)':<18} {_snapshot_taken_at(canon) if canon.exists() else '(none — run `bastion snapshot`)'}")
    base = sys_.path(_SNAP_NAMED)
    # Only list real named snapshots — skip net-snapshot's hidden swap temps (`.<name>.new.<pid>`,
    # `.<name>.prev`), which a valid snapshot name (no leading dot) can never match.
    named = (sorted(d for d in base.iterdir() if d.is_dir() and _valid_snapshot_name(d.name))
             if base.exists() else [])
    for d in named:
        print(f"  {d.name:<18} {_snapshot_taken_at(d)}")
    if not named:
        print("  (no named snapshots — `bastion snapshot --name <name>`)")
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    """Restore a snapshot (net-rollback) — idempotent, gentle; safe when state matches. With a
    NAME, restore that named snapshot into the active slot first, then roll back to it."""
    ctx = build_context(args)
    sys_ = ctx.system
    name = getattr(args, "name", None)
    reason = getattr(args, "reason", None) or (f"rollback:{name}" if name else "manual")
    # "current"/"auto" name the auto slot, which net-rollback already restores by default — accept
    # them (instead of erroring "no named snapshot 'current'") and fall through to the plain path.
    if name in _RESERVED_SNAPSHOT_NAMES:
        name = None
    if name:
        if not _valid_snapshot_name(name):
            print(f"bastion rollback: invalid name {name!r}", file=sys.stderr)
            return 1
        if not _require_root(sys_, "bastion rollback"):
            return 1
        if not _restore_named_snapshot(sys_, name):
            print(f"bastion rollback: no named snapshot {name!r} (see `bastion snapshots`)",
                  file=sys.stderr)
            return 1
        print(f"bastion rollback: restored named snapshot '{name}' to the active slot; "
              "running net-rollback...")
    return _run_sbin(ctx, "net-rollback", reason)


def cmd_teardown(args: argparse.Namespace) -> int:
    """Full teardown: uninstall every installed layer (reverse order, so dependents go before L0) and
    remove bastion's runtime config (`/etc/bastion`, `/etc/edge-*`), with L0's uninstall restoring
    nftables.service to its pre-bastion state. The clean counterpart to `bastion setup` — and what the
    package's pre_remove hook runs, so `pacman -R` leaves no stale config/units behind (F11)."""
    ctx = build_context(args)
    sys_ = ctx.system
    if sys_.is_live and not _require_root(sys_, "bastion teardown"):
        return 1
    installed = [lid for lid in layermod.REGISTRY
                 if (ly := layermod.get(lid)) and ly.status(ctx).installed]
    if not getattr(args, "yes", False):
        print("bastion teardown will UNINSTALL all installed layers and remove /etc/bastion + "
              "/etc/edge-* config.")
        print(f"  installed layers: {', '.join(installed) or '(none)'}")
        if input("  type 'teardown' to confirm: ").strip() != "teardown":
            print("aborted — nothing changed.")
            return 1
    for lid in reversed(installed):
        try:
            print(f"  uninstalling {lid}...")
            layermod.get(lid).uninstall(ctx)
        except Exception as exc:                       # noqa: BLE001 — keep tearing down on error
            print(f"  ! {lid} uninstall error: {exc} (continuing)")
    if not getattr(args, "keep_config", False):
        for d in ("/etc/bastion", "/etc/edge-reconciler", "/etc/edge-ai"):
            p = sys_.path(d)
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
                print(f"  removed {d}")
    if sys_.is_live:
        sys_.run("systemctl", "daemon-reload")
    print("bastion teardown: complete.")
    return 0


# P4: deadman cutover. `bastion switch` applies the bastion ruleset behind an auto-reverting timer so
# a cutover that locks the operator out (which edge-watchdog's egress-only healing would never catch)
# self-reverts. The transient unit name is shared with cmd_confirm, which disarms it.
_SWITCH_DEADMAN_UNIT = "bastion-switch-deadman"


def _switch_manual_rollback(ctx: Context) -> str:
    """The scope/mode-aware manual one-liner to undo a switch by hand (printed before applying, so the
    operator has it even if the deadman or their session dies)."""
    mode = ctx.mode
    table = "inet bastion" if mode == "endpoint" else "inet edge"
    scope = ctx.config.get("machine", {}).get("firewall_scope", "exclusive")
    if scope == "cooperative":
        teardown = f"sudo nft delete table {table}"
        if mode != "endpoint":
            teardown += "; sudo nft delete table ip edge_nat"
    else:
        teardown = "sudo nft flush ruleset"
    return f"{teardown}; sudo systemctl restart ufw 2>/dev/null || true"


def cmd_switch(args: argparse.Namespace) -> int:
    """Deadman cutover (P4): apply the bastion firewall behind an auto-reverting timer. Order: (1)
    print the manual rollback one-liner FIRST, (2) net-snapshot the known-good state, (3) apply
    (generate + firewall reload), (4) arm a `systemd-run` timer that runs net-rollback after
    --minutes, (5) tell the operator to `bastion confirm` within the window. If apply or arming
    fails, roll back immediately. Live-only — a staged --root/--dry-run previews and changes nothing."""
    ctx = build_context(args)
    sys_ = ctx.system
    minutes = getattr(args, "minutes", 10)
    if minutes <= 0:
        print("bastion switch: --minutes must be a positive integer", file=sys.stderr)
        return 1

    # (1) manual rollback one-liner, ALWAYS first (so a preview shows it without needing root).
    print("bastion switch: if you lose access after the cutover, roll back by hand with:")
    print(f"    {_switch_manual_rollback(ctx)}")

    live = sys_.is_live and not getattr(args, "dry_run", False)
    if not live:
        print("  (preview — staged --root / --dry-run: nothing applied, no deadman armed)")
        return 0

    # The live cutover (snapshot → apply → arm) needs real root.
    if not _require_root(sys_, "bastion switch"):
        return 1

    # (2) snapshot known-good — no cutover without a rollback point.
    if _run_sbin(ctx, "net-snapshot") != 0:
        print("bastion switch: net-snapshot failed — aborting (won't cut over without a snapshot)",
              file=sys.stderr)
        return 1

    # (3) apply: regenerate + reload the firewall.
    if cmd_generate(argparse.Namespace(conf=getattr(args, "conf", None), templates=None,
                                       out=None, check=False)) != 0:
        print("bastion switch: generate failed — not applied", file=sys.stderr)
        return 1
    if cmd_firewall(argparse.Namespace(action="reload", conf=getattr(args, "conf", None),
                                       root=getattr(args, "root", None))) != 0:
        print("bastion switch: firewall reload FAILED — rolling back now", file=sys.stderr)
        _run_sbin(ctx, "net-rollback", "switch-apply-failed")
        return 1

    # (4) arm the deadman: net-rollback fires after --minutes unless cancelled.
    rollback = str(sys_.path(f"{ctx.sbin_dir}/net-rollback"))
    armed = sys_.run("systemd-run", f"--unit={_SWITCH_DEADMAN_UNIT}", f"--on-active={minutes}min",
                     rollback, "switch-deadman").returncode
    if armed != 0:
        print("bastion switch: WARNING — could not arm the deadman timer; rolling back now for safety",
              file=sys.stderr)
        _run_sbin(ctx, "net-rollback", "switch-deadman-arm-failed")
        return 1

    # (5) tell the operator how to keep it.
    print(f"bastion switch: APPLIED behind a {minutes}-min deadman ({_SWITCH_DEADMAN_UNIT}).")
    print(f"  run `bastion confirm` within {minutes} min to KEEP it — otherwise it auto-reverts.")
    return 0


def cmd_confirm(args: argparse.Namespace) -> int:
    """Confirm the box is genuinely reachable, then cancel a `bastion switch`/setup deadman if one is
    armed — the operator running this IS the 'I still have access' signal a cutover waits for (P4).
    Two-part check: egress stable (net-confirm) AND, in edge mode, a FRESH inbound connection proven
    (net-confirm-ingress) — because egress alone can't see an INGRESS lockout (a reshape that blocks
    inbound SSH is egress-stable), and a pre-switch SSH session rides through on established/related so
    it is not proof of new ingress (H25). Cancel only when the required checks pass, so a confirm that
    can't prove reachability lets the deadman revert. Does NOT stop the standing L6 edge-watchdog —
    that self-heal keeps running (F15); only the transient cutover deadman timer is disarmed.

    `--force` is the present-operator override: the egress probe gates the DEFAULT disarm, but a
    present operator whose egress is down for a reason unrelated to the change (fresh install before
    egress is up, an ISP/probe-host outage) would otherwise be forced into an auto-revert they don't
    want. `--force` disarms the deadman on the operator's explicit assertion, WITHOUT waiting on the
    45s probe (so the deadman can't fire mid-probe), and verifies the timer is actually gone before
    reporting success. Egress is NOT verified under --force — the warning says so."""
    ctx = build_context(args)
    sys_ = ctx.system
    unit = f"{_SWITCH_DEADMAN_UNIT}.timer"

    if getattr(args, "force", False):
        # Operator-present override. Disarm needs a live root system (systemctl); refuse clearly
        # rather than silently no-op and let the operator think they're safe.
        if not (sys_.is_live and sys_.is_root):
            print("bastion confirm --force: need root on a live system to disarm the deadman.",
                  file=sys.stderr)
            return 1
        was_armed = sys_.unit_active(unit)
        # Disarm FIRST and DON'T run the 45s net-confirm probe: the whole point of --force is not to
        # wait on egress, and a probe ahead of the disarm could let the deadman fire mid-probe and
        # revert the very config we're keeping.
        sys_.run("systemctl", "stop", unit)
        if sys_.unit_active(unit):                     # verify the stop actually took
            print(f"bastion confirm --force: FAILED to disarm the deadman ({unit} still active) — "
                  f"your config may auto-revert. Retry, or `sudo systemctl stop {unit}` by hand.",
                  file=sys.stderr)
            return 1
        if was_armed:
            print("bastion confirm: WARNING — egress was NOT verified and remote access paths other "
                  "than this session were NOT checked; deadman DISARMED on operator override.")
            sys_.run("logger", "-t", "bastion",
                     "confirm --force: deadman disarmed on operator override (egress unverified)")
        else:
            print("bastion confirm --force: no active deadman timer to disarm. If you just applied a "
                  "change, it may have ALREADY auto-reverted — re-apply and confirm sooner.")
        return 0

    rc = _run_sbin(ctx, "net-confirm")
    if rc != 0:
        if sys_.is_live and sys_.is_root and sys_.exists(f"{ctx.sbin_dir}/net-confirm"):
            # net-confirm actually ran (installed + root + live) and reported egress down → teach the
            # escape hatch. Gate on the script existing so a "not installed" rc=1 doesn't misfire it.
            print("bastion confirm: egress not verified, so the deadman stays armed (it will auto-"
                  "revert). If you are PRESENT with admin access and want to KEEP this config anyway — "
                  "e.g. a fresh install, or an ISP/probe-host outage unrelated to your change — re-run: "
                  "bastion confirm --force", file=sys.stderr)
        return rc

    # Egress is up. In EDGE mode, ALSO require proof that a FRESH inbound connection (accepted AFTER
    # the deadman armed) reached us through the NEW ruleset — egress stability says nothing about an
    # INGRESS lockout (a trusted_hosts/zones reshape that blocks inbound SSH), and a pre-switch SSH
    # session rides through on conntrack established/related so its presence is not proof either (H25).
    # Endpoint mode has no inbound-SSH access path to prove, so it keeps the egress-only contract. Gate
    # on the helper EXISTING so an install predating it degrades to egress-only, not refuse-every-confirm.
    if ctx.mode != "endpoint" and sys_.exists(f"{ctx.sbin_dir}/net-confirm-ingress"):
        rc = _run_sbin(ctx, "net-confirm-ingress")
        if rc != 0:
            if sys_.is_live and sys_.is_root:
                print("bastion confirm: egress is up, but a FRESH inbound connection could NOT be "
                      "proven — the deadman stays armed (it will auto-revert). This is the ingress-"
                      "lockout guard: a change that blocks inbound SSH still looks fine from egress "
                      "alone. To KEEP this config, RECONNECT with a NEW SSH session and re-run `bastion "
                      "confirm` (a session opened after the switch proves inbound works). If you are "
                      "PRESENT at the console with no new SSH to make, re-run: bastion confirm --force",
                      file=sys.stderr)
            return rc

    # Egress up and (edge) fresh-ingress proven → cancel the pending net-rollback.
    if sys_.is_live and sys_.is_root:
        # Stop the transient timer (no-op if none armed); cancels the pending net-rollback.
        sys_.run("systemctl", "stop", unit)
    return rc


def cmd_recovery(args: argparse.Namespace) -> int:
    """Operate the bastion-recovery rescue service (start/stop/extend/status)."""
    # status is read-only (it just reports the rescue user/timer/ports); the mutating actions
    # create the ephemeral user + OTP and toggle the transient unit, so they require root.
    return _run_sbin(build_context(args), "bastion-recovery", args.action,
                     need_root=args.action != "status")


_UPDATE_UNITS = {"feeds": "edge-feed.service", "dnsblock": "edge-dnsblock.service"}


def cmd_update(args: argparse.Namespace) -> int:
    """Trigger a feed/dnsblock refresh now (the systemd oneshot the timer normally runs), instead
    of waiting for the timer. The unit keeps the same sandboxing/StateDirectory as the scheduled run."""
    ctx = build_context(args)
    sys_ = ctx.system
    if not _require_root(sys_, "bastion update"):
        return 1
    unit = _UPDATE_UNITS[args.target]
    print(f"bastion update: running {unit} now...")
    rc = sys_.run("systemctl", "start", unit, capture=False).returncode
    if rc == 0:
        extra = " — the reconciler applies the refreshed list within ~60s" if args.target == "feeds" else ""
        print(f"  {unit} completed{extra}.")
    else:
        print(f"  failed to run {unit} — is the layer that provides it installed?", file=sys.stderr)
    return rc


def cmd_upgrade(args: argparse.Namespace) -> int:
    """Redeploy the operational scripts (/usr/local/sbin) from the installed package, for every
    script whose deployed copy has drifted from — or is missing vs — the package copy.

    Closes the H13 'silent-stale sbin' gap: a bare `pacman -U`/wheel upgrade refreshes the package
    data but leaves the DEPLOYED root copies untouched, so security code (the reconciler's decision
    filter, the kill switch) keeps running the OLD bytes while `bastion --version` reads new. The
    surgical fix — per-script `install_script` (atomic temp+chmod+replace) — is what the expert
    `bastion layer install <owning-layer>` does, minus the rest of that layer's install(): NO
    firewall reload, NO nft render, NO service re-enable. It never writes nft (reconciler stays the
    sole writer) and is strictly safer than a full re-install.

    SCOPE: package-static sbin scripts ONLY. Rendered config + systemd units come from machine.conf
    via `bastion generate` (which auto-reloads systemd); this verb DETECTS that drift and points at
    generate but never runs it (generate can clobber hand-added allowlist entries). Logrotate
    drop-ins are refreshed only by a full `bastion layer install`. `--check` reports what would be
    redeployed and touches nothing. Exit 0 ⇒ sbin verified current; 1 ⇒ drift found/remaining or a
    check could not be completed."""
    ctx = build_context(args)
    sys_ = ctx.system
    check = getattr(args, "check", False)
    if not check and not _require_root(sys_, "bastion upgrade"):
        return 1

    drift, problems = _artifact_drift_scan(ctx)
    for p in problems:                      # F4: undeterminable is loud, never silent-"clean".
        print(f"  [WARN] could not check {p}", file=sys.stderr)

    rc = 0
    if not drift:
        if problems:
            print("bastion upgrade: no drift found in the layers that COULD be checked "
                  "(see warnings above — some could not be determined).")
            rc = 1
        else:
            print("bastion upgrade: all installed-layer scripts match the package — "
                  "nothing to redeploy.")
    else:
        print(f"bastion upgrade: {'would redeploy' if check else 'redeploying'} "
              f"{len(drift)} script(s):")
        for script, status, layer in drift:
            tag = "" if check else " — done"
            print(f"  {script} ({status}) [{layer.name}]{tag}")
            if not check:
                layer.install_script(ctx, script)
        if check:
            rc = 1                          # drift present ⇒ action needed (hook/CI signal).
        else:
            # Verify the EFFECT, don't trust that install_script "ran" (distrust-your-negatives).
            remaining, _ = _artifact_drift_scan(ctx)
            if remaining:
                print(f"bastion upgrade: WARNING — {len(remaining)} script(s) STILL drifted after "
                      f"redeploy: {', '.join(s for s, _, _ in remaining)}", file=sys.stderr)
                rc = 1
            else:
                print(f"bastion upgrade: {len(drift)} script(s) redeployed; "
                      f"sbin now matches the package.")

    # F3: never let the operator read this as full currency while rendered config/units still
    # differ — surface that drift and point at generate (which owns + reloads them).
    try:
        cdrift, _n = _drift_report(ctx, find_templates_dir(getattr(args, "templates", None)))
    except Exception as exc:                                    # noqa: BLE001
        print(f"  [WARN] could not check config/unit drift ({exc})", file=sys.stderr)
    else:
        if cdrift:
            print(f"bastion upgrade: NOTE — {len(cdrift)} rendered config/unit file(s) also differ "
                  f"from machine.conf — run `bastion generate` to refresh them (it reloads systemd).")
    return rc


# --- B3: drift detection. Compare each active-layer managed config (and machine.env) to what
#     `bastion generate` would produce right now, so hand-edits / stale files / a failed reload
#     surface instead of silently diverging from machine.conf. ---
def _drift_report(ctx: Context, templates_dir: Path) -> tuple[list[tuple[str, str]], int]:
    """Returns (drift, n_ok): drift is a list of (dest, 'MISSING'|'DRIFTED'); n_ok counts files
    whose on-disk content matches the freshly-rendered template byte-for-byte."""
    sys_, config, mode = ctx.system, ctx.config, ctx.mode
    active_rels = active_template_rels(config, mode)
    drift: list[tuple[str, str]] = []
    n_ok = 0
    for rel, abs_path in iter_templates(templates_dir):
        if rel.as_posix() not in active_rels:
            continue
        dest = manifest_dest(rel, mode, Path("/"))
        if dest is None:
            continue
        want = templates.render_file(abs_path, config)
        live = sys_.path(str(dest))
        if not live.exists():
            drift.append((str(dest), "MISSING"))
        elif live.read_text() != want:
            drift.append((str(dest), "DRIFTED"))
        else:
            n_ok += 1
    env_dest = "/etc/bastion/machine.env"
    env_live = sys_.path(env_dest)
    want_env = state.render_machine_env(config)
    if not env_live.exists():
        drift.append((env_dest, "MISSING"))
    elif env_live.read_text() != want_env:
        drift.append((env_dest, "DRIFTED"))
    else:
        n_ok += 1
    return drift, n_ok


def _artifact_drift_scan(ctx: Context):
    """The shared oracle behind `doctor`'s artifact-drift row and `bastion upgrade`. Returns
    ``(drift, problems)``:
      drift    = [(script, 'STALE'|'MISSING', layer)] — deployed sbin copy differs from / is
                 missing vs the package copy, for each INSTALLED layer.
      problems = human strings for things that could NOT be determined (a layer whose status()
                 threw, a package copy that isn't on disk). Distrust-your-negatives: an empty
                 drift list is only "clean" when problems is ALSO empty — a swallowed error must
                 never read as "nothing to redeploy".

    Sources its "new" bytes from ``ctx.scripts_dir`` — the SAME path `Layer.install_script` deploys
    FROM — so the redeployer and the drift check can never disagree about which package copy is
    canonical (they would under a `--scripts` override that only one side honored)."""
    drift: list[tuple[str, str, object]] = []
    problems: list[str] = []
    scripts_dir = ctx.scripts_dir
    sys_ = ctx.system
    for layer in layermod.all_layers():
        try:
            installed = layer.status(ctx).installed
        except Exception as exc:                         # noqa: BLE001
            problems.append(f"{getattr(layer, 'name', '?')}: status check failed ({exc})")
            continue
        scripts = getattr(layer, "scripts", ())
        # H26: do NOT gate solely on status().installed. A real layer's status() is all-scripts-present,
        # so a release that ADDS a script to an installed layer flips it to "not installed (missing:
        # <new script>)" — and skipping here would mean `bastion upgrade` NEVER deploys that new script
        # (it can't, because the script is missing → circular), while doctor's drift row false-greens
        # (the layer was skipped, not verified). Scan any layer that is installed OR PARTIALLY PRESENT
        # (>=1 of its scripts already on disk); only a layer with NONE of its scripts deployed is
        # genuinely absent and skipped — preserving the H13 boundary that pacman -U (which never DELETES
        # an sbin copy) must not resurrect the scripts of a layer the operator never installed.
        present = any(sys_.exists(f"{ctx.sbin_dir}/{s}") for s in scripts)
        if not installed and not present:
            continue
        for script in scripts:
            src = scripts_dir / script
            if not src.is_file():
                problems.append(f"{script}: package copy not found at {src}")
                continue
            dst = sys_.path(f"{ctx.sbin_dir}/{script}")
            if not dst.exists():
                drift.append((script, "MISSING", layer))
            elif dst.read_bytes() != src.read_bytes():
                drift.append((script, "STALE", layer))
    return drift, problems


def _artifact_drift(ctx: Context) -> list[tuple[str, str]]:
    """Doctor's view of the drift oracle: [(script, 'STALE'|'MISSING')] only (undeterminable cases
    are surfaced by `bastion upgrade`, not doctor's one-line row). See `_artifact_drift_scan`."""
    drift, _problems = _artifact_drift_scan(ctx)
    return [(script, status) for script, status, _layer in drift]


# H6 — live-kernel-vs-rendered-file staleness detection.
# `verify`/`_drift_report` compare the rendered file to disk; nothing compared the file to the
# LOADED kernel ruleset, so `generate` without a `firewall reload` left the kernel behind while
# every health signal stayed green (a WireGuard accept in /etc/nftables.conf, absent from the
# kernel, silently dropped the tunnel). We detect it by *differential canonicalization*: load the
# on-disk file into a throwaway net namespace so the SAME nft binary canonicalizes it exactly as
# the real load did, then diff each managed table against the live dump after normalizing the
# parts that legitimately differ on a synced box.

# Reconciler-filled sets ship EMPTY in the file and are populated + self-expire at runtime, so
# their live elements always differ from the file — exclude their elements. trusted_hosts is
# machine.conf-static (rendered INTO the file), so it stays IN the compare.
_VOLATILE_SETS = frozenset(
    f"{s}{v}" for s in ("blk_feed", "cs_block", "ai_block", "ai_ratelimit", "ai_tarpit")
    for v in ("", "6"))
_RECOVERY_RULE_TAG = "bastion-recovery"   # bastion-recovery punches a transient comment-tagged accept


def _normalize_table_dump(text: str) -> str:
    """Strip the parts of an `nft list table` dump that legitimately differ between the rendered
    file and a live-but-synced kernel: volatile-set elements, per-packet counters, and the
    transient bastion-recovery accept. Both sides are already nft-canonical (same binary)."""
    out: list[str] = []
    cur_set: str | None = None
    skip_elems = False
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"set\s+(\S+)\s*\{", s)
        if m:
            cur_set = m.group(1)
        if skip_elems:                                  # inside a volatile set's elements block
            if s.endswith("}"):
                skip_elems = False
            continue
        if cur_set in _VOLATILE_SETS and s.startswith("elements = {"):
            skip_elems = not s.endswith("}")            # multi-line block → skip to its close
            continue
        if _RECOVERY_RULE_TAG in s:                     # recovery's runtime punch — never in the file
            continue
        out.append(re.sub(r" counter packets \d+ bytes \d+", "", line).rstrip())
    return "\n".join(out).strip()


def _split_table_dumps(marked: str) -> dict[tuple[str, str], str]:
    """Split the netns listing (each table preceded by a `@@ <family> <table>` marker) into a
    {(family, table): dump} map."""
    res: dict[tuple[str, str], str] = {}
    cur: tuple[str, str] | None = None
    buf: list[str] = []
    for line in marked.splitlines():
        if line.startswith("@@ "):
            if cur is not None:
                res[cur] = "\n".join(buf)
            parts = line.split()
            cur, buf = (parts[1], parts[2]), []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        res[cur] = "\n".join(buf)
    return res


def _ruleset_stale(ctx: Context):
    """H6: is the LIVE kernel ruleset stale vs the on-disk /etc/nftables.conf? Returns
    ``(stale: bool, where: str)`` or ``None`` when undeterminable — non-live/--root, non-root,
    the base table not loaded, the file absent, or `unshare`/netns unavailable (hardened kernel).
    None ⇒ report "unknown", NEVER a false STALE."""
    sys_ = ctx.system
    if not sys_.is_live or not sys_.is_root:
        return None
    conf = sys_.path("/etc/nftables.conf")
    if not conf.exists():
        return None
    tables = [("inet", "bastion")] if ctx.mode == "endpoint" else [("inet", "edge"), ("ip", "edge_nat")]
    from . import worldstate
    if worldstate.firewall_loaded(sys_, *tables[0]) is not True:
        return None                                     # "not loaded" is a different story
    # Expected: nft canonicalizes the file in a fresh netns exactly as the real load did.
    listing = "; ".join(f"echo '@@ {f} {t}'; nft list table {f} {t} 2>/dev/null" for f, t in tables)
    exp = sys_.run("unshare", "-rn", "bash", "-c",
                   f"nft -f {shlex.quote(str(conf))} >/dev/null 2>&1 || exit 3; {listing}")
    if exp.returncode != 0:
        return None                                     # netns/unshare unavailable → unknown
    expected = _split_table_dumps(exp.stdout)
    diffs: list[str] = []
    for f, t in tables:
        live = sys_.run("nft", "list", "table", f, t)
        exp_norm = _normalize_table_dump(expected.get((f, t), ""))
        live_norm = _normalize_table_dump(live.stdout) if live.returncode == 0 else ""
        if exp_norm != live_norm:
            diffs.append(f"{f} {t}")
    return (bool(diffs), ", ".join(diffs))


def cmd_verify(args: argparse.Namespace) -> int:
    import json as _json
    ctx = build_context(args)
    as_json = getattr(args, "json", False)
    if not ctx.config:
        if as_json:
            print(_json.dumps({"error": "no machine.conf — run `bastion setup` / `bastion generate`",
                               "mode": ctx.mode, "root": str(ctx.system.root)}, indent=2))
        else:
            print("bastion verify: no machine.conf — run `bastion setup` / `bastion generate` first",
                  file=sys.stderr)
        return 1
    sv = state.conf_schema_version(ctx.config)
    templates_dir = find_templates_dir(getattr(args, "templates", None))
    drift, n_ok = _drift_report(ctx, templates_dir)
    if as_json:
        print(_json.dumps({
            "mode": ctx.mode, "root": str(ctx.system.root), "clean": not drift,
            "schema_current": sv >= state.CONF_SCHEMA_VERSION,
            "drift": {"ok": n_ok, "issues": [{"dest": d, "status": s} for d, s in drift]},
        }, indent=2))
        return 1 if drift else 0
    if sv < state.CONF_SCHEMA_VERSION:
        print(f"  NOTE: machine.conf is schema v{sv} (current v{state.CONF_SCHEMA_VERSION}) — "
              "run `bastion migrate` to update it.")
    print(f"bastion verify (mode={ctx.mode}, root={ctx.system.root}): "
          f"{n_ok} generated file(s) match disk")
    for dest, status in drift:
        print(f"  [{status}] {dest}")
    if drift:
        print(f"  {len(drift)} file(s) differ from `bastion generate`. Re-run `bastion generate` "
              "(then `bastion firewall reload` for the ruleset) to reconcile — or fold your "
              "hand-edits back into machine.conf.")
        return 1
    print("  no drift — generated files match disk. (This checks files, not the loaded ruleset — "
          "run `bastion doctor` to confirm the live kernel is in sync.)")
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    """Carry an older machine.conf forward to the current schema (F5). --check reports whether a
    migration is due (rc1 if so) without writing; otherwise it rewrites the conf in place (atomic).
    A no-op on an already-current conf."""
    ctx = build_context(args)
    if not ctx.config:
        print("bastion migrate: no machine.conf found — run `bastion setup` first", file=sys.stderr)
        return 1
    conf_path = state.find_conf(getattr(args, "conf", None))
    migrated, changes, start = state.migrate_conf(ctx.config)
    if start >= state.CONF_SCHEMA_VERSION and not changes:
        print(f"machine.conf already current (schema v{state.CONF_SCHEMA_VERSION}) — nothing to do")
        return 0
    if getattr(args, "check", False):
        print(f"machine.conf is schema v{start}; current is v{state.CONF_SCHEMA_VERSION} — "
              f"run `bastion migrate` to apply {len(changes)} change(s)", file=sys.stderr)
        return 1
    # writing the live /etc conf needs root; an explicit --conf to a writable path does not.
    if str(conf_path).startswith("/etc/") and not _require_root(ctx.system, "bastion migrate"):
        return 1
    state.write_conf(migrated, conf_path)
    print(f"migrated {conf_path}: schema v{start} -> v{state.CONF_SCHEMA_VERSION}")
    for c in changes:
        print(f"  - {c}")
    print("  review the result; re-run `bastion generate` if any rendered key changed.")
    return 0


# --- D2: one-shot triage. Encodes the dogfood hunt (missing binaries, drift, firewall not
#     persisted, recovery missing, AI off, unreadable secret) as a single read-only command. ---
def _cdn_blind_from_audit(sys_) -> "bool | None":
    """H14: return the reconciler's latest cs_block `cdn_blind_suspected` (True = every ban hit a
    trusted-proxy/CDN edge and was belt-rejected, so cs_block is empty → HTTP detection is blind
    behind the CDN; False = real-client bans are reaching cs_block). None = UNKNOWN — no audit log,
    no cs_block record, or a pre-H14 reconciler still deployed (record lacks the field, the H13
    stale-script case). Absent is never treated as 'not blind'. Scans only the tail (the record is
    always within the last pass) so an append-only audit log isn't re-read in full each run."""
    audit_f = "/var/log/edge-reconciler/audit.jsonl"
    if not sys_.exists(audit_f):
        return None
    import json as _json
    for line in reversed(sys_.read(audit_f).splitlines()[-500:]):
        try:
            rec = _json.loads(line)
        except ValueError:
            continue
        if rec.get("event") == "reconcile" and rec.get("set") == "cs_block":
            return rec.get("cdn_blind_suspected")
    return None


def cmd_doctor(args: argparse.Namespace) -> int:
    ctx = build_context(args)
    sys_ = ctx.system
    results: list[tuple[str, str, str]] = []

    def add(level: str, name: str, detail: str = "") -> None:
        results.append((level, name, detail))

    if not ctx.config:
        add("FAIL", "machine.conf", "absent — run `bastion setup` / `bastion generate`")
    else:
        add("OK", "machine.conf", f"mode={ctx.mode}, layers={ctx.config.get('machine', {}).get('layers', '')}")

    add("OK", "nft binary") if sys_.command_exists("nft") else \
        add("FAIL", "nft binary", "nftables not installed — the firewall cannot load")

    if sys_.exists("/etc/nftables.conf"):
        if sys_.is_live and not sys_.unit_enabled("nftables.service"):
            add("WARN", "firewall persistence",
                "nftables.service NOT enabled — the ruleset won't reload on reboot "
                "(`sudo systemctl enable nftables`)")
        else:
            add("OK", "firewall ruleset", "/etc/nftables.conf present")
    else:
        add("WARN", "firewall ruleset", "/etc/nftables.conf absent — run `bastion generate`")

    if ctx.config and sys_.is_live:
        from . import worldstate
        fam, tbl = worldstate.nft_table(ctx)
        loaded = worldstate.firewall_loaded(sys_, fam, tbl)   # SAME tri-state as state/status/TUI (E6)
        if loaded is True:
            add("OK", "base table", f"{fam} {tbl} loaded")
            try:                                              # H6: is the loaded ruleset current?
                stale = _ruleset_stale(ctx)
            except Exception as exc:                          # noqa: BLE001 — never let triage crash
                stale = None
                add("WARN", "ruleset current", f"could not check ({exc})")
            if stale is not None:
                is_stale, where = stale
                if is_stale:
                    add("WARN", "ruleset current",
                        f"live kernel ruleset is STALE vs /etc/nftables.conf ({where}) — run "
                        "`bastion firewall reload` (a `generate` without a reload leaves the kernel behind)")
                else:
                    add("OK", "ruleset current", "live kernel matches /etc/nftables.conf")
        elif loaded is False:
            add("WARN", "base table", f"{fam} {tbl} not loaded — `bastion firewall reload`")
        else:                                                 # None — live non-root: explicit unknown
            add("OK", "base table", f"{fam} {tbl} — unknown (run as root to verify)")

    if ctx.config:
        sv = state.conf_schema_version(ctx.config)
        add("OK", "config schema", f"v{sv}") if sv >= state.CONF_SCHEMA_VERSION else \
            add("WARN", "config schema",
                f"machine.conf is v{sv}, current v{state.CONF_SCHEMA_VERSION} — run `bastion migrate`")

    if ctx.config:
        try:
            drift, _ = _drift_report(ctx, find_templates_dir(getattr(args, "templates", None)))
            add("WARN", "config drift", f"{len(drift)} file(s) differ — see `bastion verify`") \
                if drift else add("OK", "config drift", "none")
        except Exception as exc:                                       # noqa: BLE001
            add("WARN", "config drift", f"could not check ({exc})")
        stale = _artifact_drift(ctx)
        if stale:
            shown = ", ".join(f"{n} ({s})" for n, s in stale[:6])
            add("WARN", "artifact drift", f"{len(stale)} installed script(s) differ from the package "
                f"— run `bastion upgrade` to redeploy them ({shown})")
        else:
            add("OK", "artifact drift", "installed scripts match the package")

    add("OK", "recovery", "bastion-recovery installed") \
        if sys_.exists(f"{ctx.sbin_dir}/bastion-recovery") else \
        add("WARN", "recovery", "bastion-recovery missing — reinstall L0 (Commandment: always present)")

    layers = [x.strip() for x in (ctx.config.get("machine", {}).get("layers", "") if ctx.config else "").split(",")]
    if "l3" in layers:
        if sys_.is_live and not sys_.unit_enabled("edge-ai.timer"):
            add("WARN", "ai timer", "edge-ai.timer not enabled — AI analysis is off (`bastion ai enable`)")
        else:
            add("OK", "ai timer", "L3 selected")
        env = "/etc/edge-ai/claude.env"
        if sys_.exists(env):
            try:
                sys_.read(env)
                add("OK", "ai secret", f"{env} readable")
            except Exception:                                          # noqa: BLE001
                add("WARN", "ai secret", f"{env} present but unreadable")

    # H14: crowdsec detection-blind-behind-CDN. If trusted_proxies is set and the reconciler's latest
    # cs_block pass flagged cdn_blind_suspected (every ban hit a CDN edge → belt-rejected → cs_block
    # empty), crowdsec is seeing the proxy edge, not the real client — HTTP detection is effectively
    # off. Assert the OUTCOME (H8 theme: efficacy, not just "layer installed"). Best-effort/live-only;
    # silent when trusted_proxies is unset or the audit log is absent.
    if "l2" in layers and ctx.config and sys_.is_live and \
            ctx.config.get("network", {}).get("trusted_proxies", "").strip():
        try:
            blind = _cdn_blind_from_audit(sys_)
            if blind is True:
                add("WARN", "crowdsec CDN detection",
                    "trusted_proxies set but every crowdsec ban hit a CDN edge (belt-rejected) — "
                    "cs_block is EMPTY, so HTTP detection is BLIND behind the CDN. Configure nginx "
                    "realip so crowdsec sees the real client (docs/layers.md, L2 behind a CDN).")
            elif blind is False:
                add("OK", "crowdsec CDN detection", "real-client bans are reaching cs_block")
        except Exception as exc:                                       # noqa: BLE001
            add("WARN", "crowdsec CDN detection", f"could not check ({exc})")

    fails = sum(1 for lvl, _, _ in results if lvl == "FAIL")
    warns = sum(1 for lvl, _, _ in results if lvl == "WARN")
    oks = sum(1 for lvl, _, _ in results if lvl == "OK")
    if getattr(args, "json", False):
        import json as _json
        print(_json.dumps({
            "mode": ctx.mode, "root": str(sys_.root),
            "checks": [{"level": lvl, "name": n, "detail": d} for lvl, n, d in results],
            "summary": {"fail": fails, "warn": warns, "ok": oks},
        }, indent=2))
        return 1 if fails else 0
    _hint = " — run `bastion setup` to configure" if ctx.mode == "unset" else ""
    print(f"bastion doctor (mode={ctx.mode}, root={sys_.root}){_hint}")
    for level, name, detail in results:
        print(f"  [{level:<4}] {name}" + (f" — {detail}" if detail else ""))
    print(f"  {fails} fail, {warns} warn, {oks} ok")
    return 1 if fails else 0


def cmd_tui(args: argparse.Namespace) -> int:
    """Launch the read-only terminal dashboard (D1). Lazily imports Textual so the rest of the CLI
    works without the optional dep; a missing dep yields a friendly hint, not a traceback."""
    from . import tui
    ctx = build_context(args)
    try:
        return tui.run_tui(ctx)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_state(args: argparse.Namespace) -> int:
    """Emit the canonical world-state document (Innovation #1) — the single versioned snapshot the
    TUI and the future GUI render from, instead of each re-probing the box. Read-only; works under
    --root. Includes the config-drift section when a machine.conf + templates are resolvable."""
    import json as _json
    from . import worldstate
    ctx = build_context(args)
    drift = None
    if ctx.config:
        try:
            drift = _drift_report(ctx, find_templates_dir(getattr(args, "templates", None)))
        except Exception:
            drift = None      # drift is best-effort; the rest of the document still emits
    doc = worldstate.gather_state(ctx, drift=drift)
    print(_json.dumps(doc, indent=(None if getattr(args, "compact", False) else 2), default=str))
    return 0


def _config_load_soft(args) -> dict:
    """Load machine.conf for a read-only config view; {} if none (a fresh box)."""
    from . import configspec
    try:
        return state.load_conf(configspec.resolve_conf_path(getattr(args, "conf", None),
                                                            getattr(args, "root", None)))
    except FileNotFoundError:
        return {}


def cmd_config(args: argparse.Namespace) -> int:
    """The configuration control room (raise machine.conf into the CLI/TUI). `config set` validates,
    writes machine.conf atomically, and runs ONLY the regen+reload that key needs. Advanced settings
    are gated behind --advanced."""
    import json as _json
    from . import configspec as cfg
    cmd = getattr(args, "config_cmd", None)

    if cmd == "set":
        res = cfg.apply_change(args.key, args.value, conf=args.conf, root=args.root,
                               dry_run=args.dry_run, advanced=args.advanced, assume_yes=args.yes)
        return res.rc

    if cmd == "get":
        s = cfg.get(args.key)
        if s is None:
            print(f"unknown setting {args.key!r} (see `bastion config list`)", file=sys.stderr)
            return 1
        print(cfg.current_value(_config_load_soft(args), s))
        return 0

    if cmd == "describe":
        s = cfg.get(args.key)
        if s is None:
            print(f"unknown setting {args.key!r} (see `bastion config list`)", file=sys.stderr)
            return 1
        print(f"{s.key}  [{s.tier}]")
        print(f"  {s.label} — {s.help}")
        print(f"  expects : {s.hint}")
        print(f"  scope   : {s.scope}" + (f" (needs layer {s.layer_gate})" if s.layer_gate else ""))
        print(f"  on change: {cfg._APPLY_DESC[s.apply]}")
        print(f"  current : {cfg.current_value(_config_load_soft(args), s) or '(unset)'}")
        return 0

    # list (default)
    config = _config_load_soft(args)
    rows = []
    for s in cfg.SETTINGS:
        if s.tier == cfg.ADVANCED and not args.advanced:
            continue
        if args.group and s.section != args.group:
            continue
        applies = cfg.applies_to(s, config)[0] if config else True
        rows.append((s, cfg.current_value(config, s), applies))
    if args.json:
        print(_json.dumps([{"key": s.key, "tier": s.tier, "scope": s.scope, "value": v,
                            "applies": ap, "apply": s.apply} for s, v, ap in rows], indent=2))
        return 0
    print("bastion config — settings" + ("" if args.advanced else " (Everyday; --advanced for the rest)"))
    w = max((len(s.key) for s, _, _ in rows), default=12)
    for s, v, ap in rows:
        mark = " " if ap else "·"  # · = doesn't apply to this node (wrong mode / inactive layer)
        tier = "ADV" if s.tier == cfg.ADVANCED else "   "
        print(f"  {mark}{tier} {s.key:<{w}}  {v or '(unset)'}")
    if not args.advanced:
        print("  (· = not applicable to this node)  ·  `bastion config describe <key>` for detail")
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    """Interactive setup wizard (§10). Phase 5: rule-based; --dry-run writes nothing."""
    from .setup.wizard import Wizard, parse_overrides
    root = Path(getattr(args, "root", None) or "/")
    if not args.dry_run and os.geteuid() != 0 and root == Path("/"):
        print("bastion setup requires root (or use --dry-run / --root for a staged preview)",
              file=sys.stderr)
        return 1
    try:
        overrides = parse_overrides(getattr(args, "set", None))
    except ValueError as e:
        print(f"bastion setup: {e}", file=sys.stderr)
        return 1
    wiz = Wizard(System(root=root), dry_run=args.dry_run, profile=args.profile, no_ai=args.no_ai,
                 overrides=overrides, bootstrap=getattr(args, "bootstrap", False),
                 stage_only=getattr(args, "stage_only", False))
    result = wiz.run()
    if result.notes:
        print("\nnotes:")
        for n in result.notes:
            print(f"  - {n}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bastion", description="Layered Linux firewall framework.")
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup", help="interactive setup wizard (detect, configure, install)")
    setup.add_argument("--dry-run", action="store_true",
                       help="walk the wizard, show what would be written; write nothing, no API calls")
    setup.add_argument("--profile", help="skip profile selection (full-edge|basic-edge|full-endpoint|"
                       "minimal-endpoint|custom)")
    setup.add_argument("--no-ai", action="store_true",
                       help="exclude the L3 AI layer from the install (no API key prompt, no edge-ai "
                            "units) — the rest of the profile is unaffected")
    setup.add_argument("--stage-only", action="store_true", dest="stage_only",
                       help="write + generate the config but do NOT load the firewall or install "
                            "layers; review it, then apply behind `bastion switch`'s deadman")
    setup.add_argument("--bootstrap", action="store_true",
                       help="soft recovery: re-detect from scratch, do NOT trust the existing "
                            "machine.conf for detected values, and show where it disagrees with the "
                            "live system (e.g. a wrong SSH port that locked you out)")
    setup.add_argument("--set", action="append", metavar="KEY=VALUE", dest="set",
                       help="set a config answer non-interactively (overrides detection + prompts); "
                            "repeatable, e.g. --set trusted_hosts=10.0.0.2 --set ssh_port=1111")
    setup.add_argument("--root", help="operate under this base dir instead of / (staged preview/testing)")
    setup.set_defaults(func=cmd_setup)

    gen = sub.add_parser("generate", help="resolve templates -> config files")
    gen.add_argument("--check", action="store_true",
                     help="validate all placeholders resolve; write nothing, make no network calls")
    gen.add_argument("--conf", help="path to machine.conf (default: standard search order)")
    gen.add_argument("--templates", help="path to templates/ dir (default: cwd or package dir)")
    gen.add_argument("--out", help="write under this base dir instead of / (for testing/dry-run)")
    gen.set_defaults(func=cmd_generate)

    st = sub.add_parser("status", help="show layer install/active state")
    st.add_argument("--health", action="store_true", help="also run each layer's health checks")
    st.add_argument("--json", action="store_true", help="emit the machine-readable status projection")
    st.add_argument("--conf", help="path to machine.conf")
    st.add_argument("--root", help="inspect under this base dir instead of / (chroot/bootstrap/testing)")
    st.set_defaults(func=cmd_status)

    tui = sub.add_parser("tui", help="read-only terminal dashboard (layers, sets, AI, audit)")
    tui.add_argument("--conf", help="path to machine.conf")
    tui.add_argument("--root", help="inspect under this base dir instead of / (testing)")
    tui.set_defaults(func=cmd_tui)

    sta = sub.add_parser("state", help="emit the canonical world-state JSON document (the TUI/GUI contract)")
    sta.add_argument("--json", action="store_true", help="(default) machine-readable JSON document")
    sta.add_argument("--compact", action="store_true", help="single-line JSON instead of indented")
    sta.add_argument("--conf", help="path to machine.conf")
    sta.add_argument("--templates", help="templates dir (for the drift section)")
    sta.add_argument("--root", help="inspect under this base dir instead of / (testing)")
    sta.set_defaults(func=cmd_state)

    cfgp = sub.add_parser("config", help="view/change machine.conf settings (the control room)")
    cfgsub = cfgp.add_subparsers(dest="config_cmd", required=True)
    _cl = cfgsub.add_parser("list", help="list settings + current values (Everyday by default)")
    _cl.add_argument("--advanced", action="store_true", help="also show Advanced (gated) settings")
    _cl.add_argument("--group", help="only this section (machine/network/ai/recovery/monitoring/...)")
    _cl.add_argument("--json", action="store_true")
    _cl.add_argument("--conf"); _cl.add_argument("--root")
    _cg = cfgsub.add_parser("get", help="print one setting's current value")
    _cg.add_argument("key"); _cg.add_argument("--conf"); _cg.add_argument("--root")
    _cd = cfgsub.add_parser("describe", help="explain a setting + what changing it does")
    _cd.add_argument("key"); _cd.add_argument("--conf"); _cd.add_argument("--root")
    _cs = cfgsub.add_parser("set", help="change a setting (validate -> write -> scoped reload)")
    _cs.add_argument("key"); _cs.add_argument("value")
    _cs.add_argument("--advanced", action="store_true", help="acknowledge an ADVANCED (dangerous) change")
    _cs.add_argument("--yes", action="store_true", help="skip the interactive confirm")
    _cs.add_argument("--dry-run", action="store_true", help="preview only; write nothing")
    _cs.add_argument("--conf"); _cs.add_argument("--root")
    cfgp.set_defaults(func=cmd_config)

    # Ergonomic domain verbs (thin wrappers over config set, inheriting validation/apply/gating).
    alw = sub.add_parser("allow", help="add an IP/CIDR to trusted_hosts (full inbound access)")
    alw.add_argument("value", nargs="?", help="IP or CIDR (omit with --list to show current)")
    alw.add_argument("--list", action="store_true", help="list current trusted hosts")
    alw.add_argument("--conf"); alw.add_argument("--root")
    alw.set_defaults(func=lambda a: _trust_mutate(a, add=True))
    dny = sub.add_parser("deny", help="remove an IP/CIDR from trusted_hosts")
    dny.add_argument("value", nargs="?"); dny.add_argument("--list", action="store_true")
    dny.add_argument("--conf"); dny.add_argument("--root")
    dny.set_defaults(func=lambda a: _trust_mutate(a, add=False))

    dnsp = sub.add_parser("dns", help="DNS settings (upstream resolver)")
    dnsp.add_argument("what", choices=["upstream"], help="the DNS setting to view/change")
    dnsp.add_argument("value", nargs="?", help="new value (omit to show current)")
    dnsp.add_argument("--conf"); dnsp.add_argument("--root")
    dnsp.set_defaults(func=cmd_dns)

    fdp = sub.add_parser("feeds", help="manage IP-blocklist feed sources (edge-feed-fetch)")
    fdp.add_argument("op", choices=["list", "add", "remove"])
    fdp.add_argument("url", nargs="?", help="feed URL for add/remove")
    fdp.add_argument("--conf"); fdp.add_argument("--root")
    fdp.set_defaults(func=cmd_feeds)

    dbp = sub.add_parser("dnsblock", help="manage DNS blocklist feed sources")
    dbp.add_argument("op", choices=["list", "add", "remove"])
    dbp.add_argument("url", nargs="?", help="feed URL for add/remove")
    dbp.add_argument("--conf"); dbp.add_argument("--root")
    dbp.set_defaults(func=cmd_dnsblock)

    zon = sub.add_parser("zones", help="manage [zones] source->action input-accept rules")
    zon.add_argument("op", choices=["list", "add", "remove"])
    zon.add_argument("name", nargs="?", help="zone name (add/remove)")
    zon.add_argument("source", nargs="?", help="any | <IP/CIDR> | iface:NAME | iface:NAME+<CIDR> (add)")
    zon.add_argument("action", nargs="*", help="all | a port list e.g. 8096 53/udp (add)")
    zon.add_argument("--dry-run", action="store_true",
                     help="preview the rule delta + clobber check; write and reload nothing")
    zon.add_argument("--yes", action="store_true",
                     help="proceed even if the live kernel has unmanaged rules the reload would flush")
    zon.add_argument("--conf"); zon.add_argument("--root")
    zon.set_defaults(func=cmd_zones)

    fwd = sub.add_parser("forwards", help="manage [forwards] ingress DNAT/port-forward rules (edge)")
    fwd.add_argument("op", choices=["list", "add", "remove"])
    fwd.add_argument("name", nargs="?", help="forward name (add/remove)")
    fwd.add_argument("portspec", nargs="?", help="WAN <proto>/<port> e.g. udp/51822 (add)")
    fwd.add_argument("dest", nargs="?", help="destination <ip>:<port> e.g. 10.8.0.1:51821 (add)")
    fwd.add_argument("--via", help="egress interface for the forwarded flow (required with --snat)")
    fwd.add_argument("--snat", help="fixed SNAT source IP (the box's own address on --via)")
    fwd.add_argument("--dry-run", action="store_true",
                     help="preview the rule delta + clobber check; write and reload nothing")
    fwd.add_argument("--yes", action="store_true",
                     help="proceed even if the live kernel has unmanaged rules the reload would flush")
    fwd.add_argument("--conf"); fwd.add_argument("--root")
    fwd.set_defaults(func=cmd_forwards)

    lay = sub.add_parser("layer", help="manage an individual layer")
    lay.add_argument("action", choices=["status", "install", "uninstall", "enable", "disable"],
                     help="status/install/uninstall a layer; enable/disable also add/remove it from "
                          "[machine] layers in machine.conf")
    lay.add_argument("name", help="layer id, e.g. l0")
    lay.add_argument("--conf", help="path to machine.conf")
    lay.add_argument("--root", help="operate under this base dir instead of / (staged install/testing)")
    lay.add_argument("--templates", help="path to templates/ dir")
    lay.add_argument("--scripts", help="path to scripts/ dir")
    lay.add_argument("--force", action="store_true",
                     help="bypass the prerequisite/dependency check (e.g. force-uninstall l0 "
                          "while dependent layers remain)")
    lay.set_defaults(func=cmd_layer)

    fw = sub.add_parser("firewall", help="manage the live nftables ruleset")
    fw.add_argument("action", choices=["reload", "status"])
    fw.add_argument("--conf", help="path to machine.conf")
    fw.add_argument("--root", help="operate under this base dir instead of /")
    fw.set_defaults(func=cmd_firewall)

    ai = sub.add_parser("ai", help="control the L3 AI analysis layer (operator kill switch)")
    ai.add_argument("action", choices=["enable", "disable", "panic", "status", "proposals",
                                       "accept", "reject", "rollback", "set-interval", "set-depth"],
                    help="enable/disable arm the AI timer; panic flushes ai_* now; status shows state; "
                         "proposals lists the review queue; accept/reject <id> resolve a proposal; "
                         "rollback <id> undoes one audit record; set-interval <dur> / set-depth <level> "
                         "change config")
    ai.add_argument("id", nargs="?", help="id for accept/reject/rollback, or value for set-interval/set-depth")
    ai.add_argument("--conf", help="path to machine.conf")
    ai.add_argument("--root", help="operate under this base dir instead of /")
    ai.set_defaults(func=cmd_ai)

    snap = sub.add_parser("snapshot", help="capture known-good network/firewall state (net-snapshot)")
    snap.add_argument("--name", help="also save this capture as a named snapshot")
    snap.add_argument("--conf", help="path to machine.conf")
    snap.add_argument("--root", help="operate under this base dir instead of /")
    snap.set_defaults(func=cmd_snapshot)

    snaps = sub.add_parser("snapshots", help="list the auto snapshot + any named snapshots")
    snaps.add_argument("--conf", help="path to machine.conf")
    snaps.add_argument("--root", help="operate under this base dir instead of /")
    snaps.set_defaults(func=cmd_snapshots)

    rb = sub.add_parser("rollback", help="restore a snapshot (net-rollback); pass a name for a named one")
    rb.add_argument("name", nargs="?", help="named snapshot to restore (omit = the auto slot)")
    rb.add_argument("--reason", help="reason string recorded in the log (default: manual)")
    rb.add_argument("--conf", help="path to machine.conf")
    rb.add_argument("--root", help="operate under this base dir instead of /")
    rb.set_defaults(func=cmd_rollback)

    td = sub.add_parser("teardown", help="full uninstall: remove all layers + bastion config "
                        "(the clean counterpart to `setup`)")
    td.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    td.add_argument("--keep-config", action="store_true", dest="keep_config",
                    help="keep /etc/bastion + /etc/edge-* config dirs (remove only layers/units)")
    td.add_argument("--conf", help="path to machine.conf")
    td.add_argument("--root", help="operate under this base dir instead of /")
    td.set_defaults(func=cmd_teardown)

    cf = sub.add_parser("confirm", help="confirm egress is stable, then disarm the watchdog (net-confirm)")
    cf.add_argument("--force", action="store_true",
                    help="disarm the deadman even if the egress probe fails — you assert you are "
                         "present and want to KEEP this config (egress is NOT verified)")
    cf.add_argument("--conf", help="path to machine.conf")
    cf.add_argument("--root", help="operate under this base dir instead of /")
    cf.set_defaults(func=cmd_confirm)

    sw = sub.add_parser("switch", help="cut over to the bastion firewall behind an auto-reverting deadman")
    sw.add_argument("--minutes", type=int, default=10,
                    help="auto-revert after this many minutes unless `bastion confirm` (default: 10)")
    sw.add_argument("--dry-run", action="store_true", help="preview only; apply nothing, arm no timer")
    sw.add_argument("--conf", help="path to machine.conf")
    sw.add_argument("--root", help="operate under this base dir instead of /")
    sw.set_defaults(func=cmd_switch)

    rec = sub.add_parser("recovery", help="operate the bastion-recovery rescue service")
    rec.add_argument("action", choices=["start", "stop", "extend", "status"])
    rec.add_argument("--conf", help="path to machine.conf")
    rec.add_argument("--root", help="operate under this base dir instead of /")
    rec.set_defaults(func=cmd_recovery)

    upd = sub.add_parser("update", help="refresh threat feeds / DNS blocklist now (run the timer's oneshot)")
    upd.add_argument("target", choices=["feeds", "dnsblock"])
    upd.add_argument("--conf", help="path to machine.conf")
    upd.add_argument("--root", help="operate under this base dir instead of /")
    upd.set_defaults(func=cmd_update)

    upg = sub.add_parser("upgrade", help="redeploy drifted /usr/local/sbin scripts from the "
                         "installed package (run after `pacman -U`/wheel upgrade; fixes silent-stale sbin)")
    upg.add_argument("--check", action="store_true",
                     help="report which scripts would be redeployed; write nothing (exit 1 if any drift)")
    upg.add_argument("--conf", help="path to machine.conf")
    upg.add_argument("--templates", help="path to templates/ dir")
    upg.add_argument("--root", help="operate under this base dir instead of / (testing/staging)")
    upg.set_defaults(func=cmd_upgrade)

    mig = sub.add_parser("migrate", help="carry an older machine.conf forward to the current schema")
    mig.add_argument("--check", action="store_true", help="report if a migration is due; don't write")
    mig.add_argument("--conf", help="path to machine.conf")
    mig.add_argument("--root", help="operate under this base dir instead of / (testing)")
    mig.set_defaults(func=cmd_migrate)

    vfy = sub.add_parser("verify", help="check live configs match what `bastion generate` would produce")
    vfy.add_argument("--json", action="store_true", help="emit the machine-readable drift report")
    vfy.add_argument("--conf", help="path to machine.conf")
    vfy.add_argument("--templates", help="path to templates/ dir")
    vfy.add_argument("--root", help="inspect under this base dir instead of /")
    vfy.set_defaults(func=cmd_verify)

    doc = sub.add_parser("doctor", help="triage a sick box (binaries, drift, persistence, recovery, AI)")
    doc.add_argument("--json", action="store_true", help="emit the machine-readable triage report")
    doc.add_argument("--conf", help="path to machine.conf")
    doc.add_argument("--templates", help="path to templates/ dir")
    doc.add_argument("--root", help="inspect under this base dir instead of /")
    doc.set_defaults(func=cmd_doctor)

    chk = sub.add_parser("check", help="run connectivity/flow checks (wraps L6 flowcheck/lan-verify)")
    chk.add_argument("--full", action="store_true",
                     help="also run the LAN forward-path check (lan-verify)")
    chk.add_argument("--lan", action="store_true",
                     help="run only the LAN forward-path check (lan-verify); run while a LAN client "
                          "is generating traffic")
    chk.add_argument("--conf", help="path to machine.conf")
    chk.add_argument("--root", help="operate under this base dir instead of /")
    chk.set_defaults(func=cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
