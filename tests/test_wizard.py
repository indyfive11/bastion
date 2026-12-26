"""Setup wizard (Phase 5 / wizard.py).

`build_machine_conf` is exercised pure; the full `Wizard.run()` is driven non-interactively
(assume_defaults=True) against a fake System so the §10 flow + dry-run preview are covered with
no host access and no writes.
"""
import subprocess
from pathlib import Path

import pytest

from bastion import state, templates
from bastion.setup import detect, wizard
from bastion.system import System

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "bastion" / "machine.conf.example"

LINK = ("2: enp3s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP mode DEFAULT\n"
        "3: enp4s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP mode DEFAULT\n")
ADDR = ("2: enp3s0    inet 192.168.1.10/24 scope global enp3s0\n"
        "3: enp4s0    inet 10.0.1.1/24 scope global enp4s0\n")
ROUTE = "default via 192.168.1.1 dev enp3s0 proto dhcp\n"


@pytest.fixture(autouse=True)
def _ignore_host_conf(monkeypatch):
    """Never let the machine.conf of the box running the tests leak into a wizard run."""
    real = wizard.Wizard._load_existing_conf
    monkeypatch.setattr(wizard.Wizard, "_load_existing_conf",
                        lambda self: None if self.sys.root == Path("/") else real(self))


class FakeSystem(System):
    def __init__(self, cmds, files, have, *, live=False):
        super().__init__()
        self._cmds, self._files, self._have, self._live = cmds, files, have, live

    @property
    def is_live(self):
        return self._live

    def run(self, *args, capture=True):
        out = self._cmds.get(args, "")
        return subprocess.CompletedProcess(args, 0 if args in self._cmds else 1, out, "")

    def read(self, p):
        return self._files.get(str(p), "")

    def exists(self, p):
        return str(p) in self._files

    def command_exists(self, name):
        return name in self._have

    def unit_active(self, unit):
        return unit in self._have


def edge_system(live=False):
    cmds = {
        ("ip", "-o", "link", "show"): LINK,
        ("ip", "-o", "-4", "addr", "show"): ADDR,
        ("ip", "route", "show", "default"): ROUTE,
        ("sshd", "-T"): "port 1122\n",
    }
    files = {"/etc/os-release": "ID=arch\n"}
    have = {"pacman", "nft", "nftables.service"}
    return FakeSystem(cmds, files, have, live=live)


# --- pure build_machine_conf ----------------------------------------------

def test_profile_layers_table():
    assert wizard.PROFILE_LAYERS["full-edge"] == "l0,l1,l2,l3,l4,l5,l6"
    assert wizard.PROFILE_LAYERS["minimal-endpoint"] == "l0,l1,l6"
    assert wizard.profile_mode("basic-edge") == "edge"
    assert wizard.profile_mode("full-endpoint") == "endpoint"
    assert wizard.profile_mode("custom") is None


def test_prereq_warn_flags_crowdsec_on_arch_when_l2_selected():
    # C5: a profile that includes L2 on a pacman host warns up front that crowdsec is AUR-only.
    lines = []
    wiz = wizard.Wizard(edge_system(), dry_run=True, out=lines.append, assume_defaults=True)
    d = detect.detect(edge_system())
    wiz._prereq_warn("full-edge", d)         # full-edge => layers include l2 (crowdsec)
    joined = "\n".join(lines)
    assert "crowdsec" in joined and "AUR" in joined


def test_prereq_warn_silent_when_l2_not_selected():
    # No L2 in the profile => nothing to warn about (minimal-endpoint = l0,l1,l6).
    lines = []
    wiz = wizard.Wizard(edge_system(), dry_run=True, out=lines.append, assume_defaults=True)
    d = detect.detect(edge_system())
    wiz._prereq_warn("minimal-endpoint", d)
    assert not any("crowdsec" in l for l in lines)


def test_no_ai_excludes_l3(capsys):
    # F3: --no-ai must actually drop L3 from the layer set (it used to be a silent no-op) and skip
    # the API-key prompt — full-endpoint (l0,l1,l2,l3,l6) becomes l0,l1,l2,l6.
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="full-endpoint", no_ai=True,
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert "l3" not in result.config["machine"]["layers"].split(",")
    out = capsys.readouterr().out
    assert "--no-ai" in out and "no AI layer selected" in out


def test_default_keeps_l3():
    # The default (no --no-ai) still includes L3 — the flag is opt-out, not the default.
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="full-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    assert "l3" in wiz.run().config["machine"]["layers"].split(",")


def test_package_plan_splits_aur_crowdsec():
    # F1: the dry-run install preview must NOT put AUR-only crowdsec on the `pacman -S` line
    # (it'd fail `target not found`); it goes in a separate "install yourself" hint instead.
    lines = []
    wiz = wizard.Wizard(edge_system(), dry_run=True, out=lines.append, assume_defaults=True)
    wiz._package_plan({"machine": {"distro": "arch", "layers": "l0,l1,l2,l6"}}, "endpoint")
    preview = next(l for l in lines if "install command (preview)" in l)
    assert "crowdsec" not in preview
    assert any("crowdsec" in l and "AUR" in l for l in lines)


def test_stage_only_skips_live_load():
    # F5: --stage-only reaches the install step on a LIVE host but loads nothing — it returns the
    # "staged only" note (the live layer.install loop is never entered).
    wiz = wizard.Wizard(edge_system(live=True), stage_only=True, assume_defaults=True,
                        example_conf=str(EXAMPLE))
    config = {"machine": {"distro": "arch", "layers": "l0,l1,l6", "mode": "endpoint"}}
    _pkgs, notes = wiz._install_step(config, "endpoint")
    assert any("staged only" in n for n in notes)
    assert any("bastion switch" in n for n in notes)


class _RecSys(FakeSystem):
    def __init__(self, *, have_rollback=True):
        super().__init__({}, {}, set(), live=True)
        self.calls: list[tuple] = []
        self._have_rollback = have_rollback

    def run(self, *args, capture=True):
        self.calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    def exists(self, p):
        return self._have_rollback and "net-rollback" in str(p)


def test_arm_setup_deadman_uses_switch_unit():
    # F5: setup's first live load is wrapped in the `bastion switch` deadman, so `bastion confirm`
    # disarms it. systemd-run is armed with that unit + the requested window.
    from bastion import cli
    from types import SimpleNamespace
    sysd = _RecSys()
    wiz = wizard.Wizard(sysd, assume_defaults=True, example_conf=str(EXAMPLE))
    notes = wiz._arm_setup_deadman(SimpleNamespace(sbin_dir="/usr/local/sbin"), snapped=True, minutes=10)
    armed = [a for a in sysd.calls if a and a[0] == "systemd-run"]
    assert armed and f"--unit={cli._SWITCH_DEADMAN_UNIT}" in armed[0] and "--on-active=10min" in armed[0]
    assert any("bastion confirm" in n for n in notes)


def test_arm_setup_deadman_warns_without_rollback():
    from types import SimpleNamespace
    sysd = _RecSys(have_rollback=False)
    wiz = wizard.Wizard(sysd, assume_defaults=True, example_conf=str(EXAMPLE))
    notes = wiz._arm_setup_deadman(SimpleNamespace(sbin_dir="/usr/local/sbin"), snapped=True)
    assert not any(a and a[0] == "systemd-run" for a in sysd.calls)    # nothing armed
    assert any("NO deadman" in n for n in notes)


def test_cooperative_dry_run_lists_foreign_tables(capsys):
    # C4: cooperative scope names the co-resident nft tables it leaves intact (so the operator knows
    # bastion SAW the existing forwarding/NAT and chose not to manage it).
    wiz = wizard.Wizard(_libvirt_em_system(), dry_run=True, assume_defaults=True,
                        example_conf=str(EXAMPLE))
    d = detect.detect(_libvirt_em_system())
    wiz._scope_zones_answers(d)
    out = capsys.readouterr().out
    assert "leaves these co-resident nft tables" in out and "libvirt_network" in out


def test_build_machine_conf_edge_overlays_detection():
    base = state.load_conf(EXAMPLE)
    d = detect.detect(edge_system())
    conf = wizard.build_machine_conf(d, "full-edge", {}, base)
    assert conf["machine"]["mode"] == "edge"
    assert conf["machine"]["profile"] == "full-edge"
    assert conf["machine"]["layers"] == "l0,l1,l2,l3,l4,l5,l6"
    assert conf["machine"]["distro"] == "arch"
    assert conf["interfaces"]["wan"] == "enp3s0"
    assert conf["interfaces"]["lan"] == "enp4s0"
    assert conf["network"]["lan_ip"] == "10.0.1.1"
    assert conf["network"]["lan_cidr"] == "10.0.1.0/24"
    assert conf["network"]["gateway"] == "192.168.1.1"
    assert conf["ports"]["ssh"] == "1122"


def test_derive_dhcp_pool():
    # /24 -> familiar .100–.249 window, inside the subnet.
    assert wizard.derive_dhcp_pool("192.168.50.0/24") == ("192.168.50.100", "192.168.50.249")
    # an off-base CIDR still derives within the right network.
    assert wizard.derive_dhcp_pool("10.20.30.0/24") == ("10.20.30.100", "10.20.30.249")
    # small subnet: upper half, never outside the range.
    lo, hi = wizard.derive_dhcp_pool("192.168.9.0/28")
    import ipaddress
    net = ipaddress.ip_network("192.168.9.0/28")
    assert ipaddress.ip_address(lo) in net and ipaddress.ip_address(hi) in net
    # unparseable / blank -> no derivation (caller keeps skeleton default).
    assert wizard.derive_dhcp_pool("") == (None, None)
    assert wizard.derive_dhcp_pool(None) == (None, None)


def test_build_machine_conf_dhcp_pool_tracks_lan_cidr():
    # The gap fix: a user-supplied LAN subnet must drag the DHCP pool with it (not leave the
    # skeleton's 10.0.1.x, which would be outside the LAN).
    base = state.load_conf(EXAMPLE)
    d = detect.detect(edge_system())
    conf = wizard.build_machine_conf(d, "full-edge", {"lan_cidr": "192.168.50.0/24"}, base)
    assert conf["network"]["lan_cidr"] == "192.168.50.0/24"
    assert conf["network"]["dhcp_range_start"] == "192.168.50.100"
    assert conf["network"]["dhcp_range_end"] == "192.168.50.249"
    import ipaddress
    net = ipaddress.ip_network("192.168.50.0/24")
    assert ipaddress.ip_address(conf["network"]["dhcp_range_start"]) in net


def test_build_machine_conf_dhcp_answers_override_derivation():
    base = state.load_conf(EXAMPLE)
    d = detect.detect(edge_system())
    conf = wizard.build_machine_conf(
        d, "full-edge",
        {"lan_cidr": "192.168.50.0/24", "dhcp_range_start": "192.168.50.50",
         "dhcp_range_end": "192.168.50.60"}, base)
    assert conf["network"]["dhcp_range_start"] == "192.168.50.50"
    assert conf["network"]["dhcp_range_end"] == "192.168.50.60"


def test_build_machine_conf_answers_win():
    base = state.load_conf(EXAMPLE)
    d = detect.detect(edge_system())
    conf = wizard.build_machine_conf(
        d, "full-edge", {"ssh_port": "2200", "trusted_hosts": "10.9.9.9", "lan_iface": "br0"}, base)
    assert conf["ports"]["ssh"] == "2200"
    assert conf["network"]["trusted_hosts"] == "10.9.9.9"
    assert conf["interfaces"]["lan"] == "br0"


def test_build_machine_conf_endpoint_blanks_wan():
    base = state.load_conf(EXAMPLE)
    one = FakeSystem({("ip", "-o", "link", "show"):
                      "2: enp3s0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP mode DEFAULT\n",
                      ("ip", "-o", "-4", "addr", "show"): ADDR,
                      ("sshd", "-T"): "port 22\n"},
                     {"/etc/os-release": "ID=debian\n"}, {"apt-get"})
    d = detect.detect(one)
    conf = wizard.build_machine_conf(d, "full-endpoint", {}, base)
    assert conf["machine"]["mode"] == "endpoint"
    assert conf["machine"]["layers"] == "l0,l1,l2,l3,l6"
    assert conf["interfaces"]["wan"] == ""
    # edge-only fields blanked: no stale edge values for flowcheck/edge-watchdog to misread
    assert conf["interfaces"]["wg_vps_iface"] == ""
    assert conf["interfaces"]["wg_server_iface"] == ""
    assert conf["network"]["gateway"] == ""
    assert conf["network"]["lan_ip"] == ""
    assert conf["network"]["dns_upstream"] == ""
    assert conf["network"]["dhcp_range_start"] == ""
    assert conf["monitoring"]["relay_dst"] == ""
    # kept: the endpoint ruleset uses these
    assert conf["network"]["lan_cidr"] != ""
    assert conf["ports"]["ssh"] != ""
    # and the endpoint ruleset still resolves with the blanks in place
    endpoint_nft = REPO / "bastion" / "templates" / "nftables-endpoint.nft"
    assert templates.check_file(endpoint_nft, conf) == []


def test_build_machine_conf_resolves_all_templates():
    # The whole point of overlaying onto the example skeleton: generate has no unresolved keys.
    base = state.load_conf(EXAMPLE)
    d = detect.detect(edge_system())
    conf = wizard.build_machine_conf(d, "full-edge", {}, base)
    for tmpl in (REPO / "bastion" / "templates").rglob("*"):
        if tmpl.is_file():
            assert templates.check_file(tmpl, conf) == [], f"{tmpl} unresolved"


# --- P3: detection -> synthesis -> conf (the "point it at any box" proof) -------------------

# A libvirt+media host shaped like the EM validation fixture: 2 NICs + virbr0, libvirt's nft table,
# and a disabled ufw whose saved rules encode the source->ports policy.
_EM_UFW = """\
ufw allow from 192.168.1.0/24 to any port 8096,8989
ufw allow from 10.0.0.0/24 to any port 22,1111
ufw allow in on virbr0
ufw allow 9993
"""


def _libvirt_em_system():
    cmds = {
        ("ip", "-o", "link", "show"): LINK,
        ("ip", "-o", "-4", "addr", "show"): ADDR,
        ("ip", "route", "show", "default"): ROUTE,
        ("sshd", "-T"): "port 22\n",
        ("nft", "list", "tables"): "table inet edge\ntable ip libvirt_network\n",
        ("ufw", "show", "added"): _EM_UFW,
    }
    return FakeSystem(cmds, {"/etc/os-release": "ID=arch\n"}, {"pacman", "nft", "virsh"})


def test_synthesize_scope_cooperative_on_libvirt_box():
    d = detect.detect(_libvirt_em_system())
    assert detect.synthesize_scope(d) == "cooperative"
    assert d.proposed_scope == "cooperative"
    assert d.proposed_zones["net_192_168_1_0_24"] == "192.168.1.0/24 -> 8096, 8989"
    assert d.proposed_zones["iface_virbr0"] == "iface:virbr0 -> all"


def test_build_machine_conf_applies_synthesized_scope_and_zones():
    base = state.load_conf(EXAMPLE)
    d = detect.detect(_libvirt_em_system())
    conf = wizard.build_machine_conf(d, "full-edge", {}, base)
    # the synthesised proposal lands in machine.conf...
    assert conf["machine"]["firewall_scope"] == "cooperative"
    assert conf["zones"]["iface_virbr0"] == "iface:virbr0 -> all"
    # ...and the result is a VALID conf that resolves every template (the generalisation proof).
    assert state.validate_conf(conf)[0] == []
    for tmpl in (REPO / "bastion" / "templates").rglob("*"):
        if tmpl.is_file():
            assert templates.check_file(tmpl, conf) == [], f"{tmpl} unresolved"
    # rendered edge ruleset carries the cooperative preamble + the synthesised inline zone rules
    rendered = templates.render_file(REPO / "bastion" / "templates" / "nftables-edge.nft", conf)
    assert "flush ruleset" not in rendered
    assert "ip saddr 192.168.1.0/24 tcp dport { 8096, 8989 } accept" in rendered
    assert 'iifname "virbr0" accept' in rendered


def test_build_machine_conf_declined_synthesis_stays_exclusive():
    # An operator can decline: answers force exclusive + no zones (the conservative default).
    base = state.load_conf(EXAMPLE)
    d = detect.detect(_libvirt_em_system())
    conf = wizard.build_machine_conf(d, "full-edge", {"firewall_scope": "exclusive", "zones": {}}, base)
    assert conf["machine"]["firewall_scope"] == "exclusive"
    assert not conf.get("zones")


# --- full wizard run (non-interactive dry-run) ----------------------------

def test_wizard_writes_confirmed_mode_over_detection():
    # Regression: detection proposes edge (2 NICs + default route), but --profile minimal-endpoint
    # confirms endpoint. The WRITTEN conf must honour the confirmed mode, not fall back to
    # detection's proposed_mode.
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert result.mode == "endpoint"
    assert result.config["machine"]["mode"] == "endpoint"
    assert result.config["interfaces"]["wan"] == ""   # endpoint blanks WAN


# --- AI run-cadence control knob (ai.timer_interval) -----------------------

def test_normalize_timer_interval_accepts_systemd_spans():
    for v in ["4h", "30min", "90s", "2h30m", "1d 12h", "45m", "1d", "3600", "1week", "12hr"]:
        assert wizard.normalize_timer_interval(v) == v

def test_normalize_timer_interval_rejects_junk():
    for v in ["", "   ", "soon", "4 hours please", "every 4h", "4h!", "h4", "4hh", "-2h"]:
        assert wizard.normalize_timer_interval(v) is None

def test_normalize_timer_interval_is_case_sensitive_minutes_vs_months():
    # systemd.time(7): lowercase m = minutes, uppercase M = months — both valid, never collapsed.
    assert wizard.normalize_timer_interval("30m") == "30m"
    assert wizard.normalize_timer_interval("6M") == "6M"

def test_build_machine_conf_validates_timer_interval():
    base = state.load_conf(EXAMPLE)
    d = detect.detect(edge_system())
    conf = wizard.build_machine_conf(d, "full-edge", {"timer_interval": "2h30m"}, base)
    assert conf["ai"]["timer_interval"] == "2h30m"
    with pytest.raises(ValueError):
        wizard.build_machine_conf(d, "full-edge", {"timer_interval": "whenever"}, base)

def test_wizard_set_timer_interval_non_interactively():
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="full-edge",
                        assume_defaults=True, example_conf=str(EXAMPLE),
                        overrides={"timer_interval": "15min"})
    result = wiz.run()
    assert result.config["ai"]["timer_interval"] == "15min"

def test_ask_timer_interval_reasks_until_valid():
    feed = iter(["garbage", "2h"])
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="full-edge",
                        assume_defaults=False, example_conf=str(EXAMPLE),
                        inp=lambda *_: next(feed), out=lambda *_: None)
    assert wiz._ask_timer_interval("4h") == "2h"

def test_current_timer_interval_falls_back_to_skeleton(tmp_path):
    # No live /etc/bastion/machine.conf under this root -> the shipped skeleton default (4h).
    wiz = wizard.Wizard(System(root=tmp_path), example_conf=str(EXAMPLE), assume_defaults=True)
    assert wiz._current_timer_interval() == "4h"


def test_parse_overrides_valid_and_invalid():
    assert wizard.parse_overrides(["trusted_hosts=10.0.0.2", "ssh_port=1111"]) == {
        "trusted_hosts": "10.0.0.2", "ssh_port": "1111"}
    # F7: firewall_scope (the most safety-critical choice) is pinnable non-interactively.
    assert wizard.parse_overrides(["firewall_scope=cooperative"]) == {"firewall_scope": "cooperative"}
    assert wizard.parse_overrides(None) == {}
    # value may contain '=' (split on first only)
    assert wizard.parse_overrides(["ai_model=a=b"]) == {"ai_model": "a=b"}
    import pytest
    with pytest.raises(ValueError):
        wizard.parse_overrides(["no_equals_sign"])
    with pytest.raises(ValueError):
        wizard.parse_overrides(["bogus_key=x"])   # unknown key is a hard error, not silent
    # a bad timer_interval value is caught at the --set chokepoint (clean error, not a traceback)
    assert wizard.parse_overrides(["timer_interval=2h30m"]) == {"timer_interval": "2h30m"}
    with pytest.raises(ValueError):
        wizard.parse_overrides(["timer_interval=whenever"])


def test_wizard_set_override_wins_non_interactively():
    # The whole point: trusted_hosts (which detection can't know) is settable via --set even
    # when running non-interactively (assume_defaults=True), where a prompt would be skipped.
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE),
                        overrides={"trusted_hosts": "192.168.192.50", "ssh_port": "2222"})
    result = wiz.run()
    assert result.config["network"]["trusted_hosts"] == "192.168.192.50"
    assert result.config["ports"]["ssh"] == "2222"


def test_wizard_dry_run_edge(capsys):
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="full-edge",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert result.dry_run and result.mode == "edge" and result.profile == "full-edge"
    assert result.config["network"]["lan_ip"] == "10.0.1.1"
    # edge writes the nft edge ruleset + dnsmasq + machine.conf/env among others
    assert "/etc/nftables.conf" in result.written
    assert "/etc/dnsmasq.conf" in result.written
    assert "/etc/bastion/machine.conf" in result.written
    # full-edge needs L1–L6 packages; crowdsec is one of them
    assert "crowdsec" in result.install_plan
    out = capsys.readouterr().out
    assert "DRY RUN" in out


def test_wizard_dry_run_endpoint_skips_edge_only_outputs():
    sysd = FakeSystem({("ip", "-o", "link", "show"):
                       "2: enp3s0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP mode DEFAULT\n",
                       ("ip", "-o", "-4", "addr", "show"): ADDR,
                       ("ip", "route", "show", "default"): ROUTE,
                       ("sshd", "-T"): "port 22\n"},
                      {"/etc/os-release": "ID=arch\n"}, {"pacman"})
    wiz = wizard.Wizard(sysd, dry_run=True, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert result.mode == "endpoint"
    # endpoint nft template -> /etc/nftables.conf, but NO dnsmasq (L4 is edge-only)
    assert "/etc/nftables.conf" in result.written
    assert "/etc/dnsmasq.conf" not in result.written


def test_wizard_explicit_endpoint_profile_drives_mode(capsys):
    # edge topology proposed, but an explicit endpoint --profile seeds endpoint mode (user intent);
    # the profile is honoured, not silently downgraded.
    wiz = wizard.Wizard(edge_system(), dry_run=True, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert result.mode == "endpoint" and result.profile == "minimal-endpoint"
    assert result.config["machine"]["layers"] == "l0,l1,l6"
    assert "/etc/dnsmasq.conf" not in result.written
    out = capsys.readouterr().out
    assert "detection proposed edge" in out and "implies endpoint" in out


def test_wizard_dry_run_writes_nothing(tmp_path, capsys):
    # Sanity: a dry run must not create any file under a redirected root.
    sysd = edge_system()
    sysd.root = tmp_path
    wiz = wizard.Wizard(sysd, dry_run=True, profile="full-edge",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    wiz.run()
    assert list(tmp_path.rglob("*")) == []


def test_wizard_live_apply_writes_conf_and_generates(tmp_path):
    # Non-dry-run step 6 (§10): the wizard SERIALIZES its own built config to machine.conf and
    # runs generate — no hand-authored conf. Staged under a temp root so the test stays offline.
    sysd = edge_system(live=False)
    sysd.root = tmp_path
    wiz = wizard.Wizard(sysd, dry_run=False, profile="full-edge",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert not result.dry_run
    # machine.conf written, loadable, and carries the detected values (round-trip).
    conf = tmp_path / "etc/bastion/machine.conf"
    assert conf.is_file()
    loaded = state.load_conf(conf)
    assert loaded["machine"]["mode"] == "edge"
    assert loaded["interfaces"]["wan"] == "enp3s0"
    assert loaded["network"]["lan_cidr"] == "10.0.1.0/24"
    # generate rendered the active-layer configs + machine.env under the staged root.
    assert (tmp_path / "etc/nftables.conf").is_file()
    assert (tmp_path / "etc/bastion/machine.env").is_file()
    assert (tmp_path / "etc/dnsmasq.conf").is_file()          # L4 active in full-edge
    # the rendered ruleset has no leftover placeholders.
    body = (tmp_path / "etc/nftables.conf").read_text()
    assert templates.find_placeholders(body) == set()


# --- live full orchestration (step 7 install + step 8 verify) -------------

class _StubLayer:
    """Records install() without touching the real system (nft/systemd/files). Delegates
    owned_templates to the real layer so step-6 generate (which also goes through layers.get)
    still resolves the active-layer template set."""
    def __init__(self, lid, calls, real=None):
        self.name, self.packages, self._lid, self._calls = lid, (f"{lid}-pkg",), lid, calls
        self._real = real
        # M5b: expose the real layer's prerequisites so the skip-cascade (l1 -> l2/l3) is exercised.
        self.prerequisites = tuple(getattr(real, "prerequisites", ())) if real else ()

    def required_packages(self, config):
        return self.packages          # M5b: stub layers need all their (synthetic) packages

    def install(self, ctx):
        self._calls.append(self._lid)

    def owned_templates(self, mode):
        return self._real.owned_templates(mode) if self._real else set()


class _FakeMgr:
    name = "fakepkg"
    repo_unavailable = ()

    def __init__(self, missing_pkgs=()):
        self.installed = None
        self.refreshed = False
        self._missing = list(missing_pkgs)     # packages that stay absent after the batch (M5a probe)

    def refresh(self, sysd, *, force=False):
        self.refreshed = True

    def install(self, sysd, pkgs):
        from bastion.setup.pkg import InstallResult
        self.installed = list(pkgs)
        return InstallResult(command=["fakepkg", "-S", *pkgs], ran=True, returncode=0,
                             missing=list(pkgs))

    def missing(self, sysd, pkgs):
        # M5a re-query seam: which of `pkgs` are still absent after the batch install.
        return [p for p in pkgs if p in self._missing]

    def install_command(self, pkgs):
        return ["fakepkg", "-S", *pkgs]

    def unavailable_hint(self, pkgs):
        return f"install out of band: {', '.join(pkgs)}"


class _LiveFake(FakeSystem):
    """is_live=True but writes stay under a temp root; flowcheck rc is injectable."""
    def __init__(self, tmp_path, *, flowcheck_rc=0, has_flowcheck=True):
        cmds = {("ip", "-o", "link", "show"): LINK,
                ("ip", "-o", "-4", "addr", "show"): ADDR,
                ("ip", "route", "show", "default"): ROUTE,
                ("sshd", "-T"): "port 22\n"}
        files = {"/etc/os-release": "ID=arch\n"}
        if has_flowcheck:
            files["/usr/local/sbin/flowcheck"] = ""
        super().__init__(cmds, files, {"pacman", "nft", "nftables.service"}, live=True)
        self.root = tmp_path
        self._flowcheck_rc = flowcheck_rc

    def run(self, *args, capture=True):
        if args and str(args[0]).endswith("/flowcheck"):
            return subprocess.CompletedProcess(args, self._flowcheck_rc, "", "")
        return super().run(*args, capture=capture)


def _patch_orchestration(monkeypatch, missing=(), repo_unavailable=()):
    """Stub the package manager + layer registry so the live path is exercised without installing
    anything or loading real nft rules. `missing` = packages that stay absent after the batch (M5a);
    `repo_unavailable` = the manager's vendor/AUR-only set. Returns (mgr, layer_install_calls)."""
    import bastion.layers as layermod
    from bastion.setup import pkg as pkgmod
    real = dict(layermod.REGISTRY)
    calls: list[str] = []
    mgr = _FakeMgr(missing_pkgs=missing)
    mgr.repo_unavailable = tuple(repo_unavailable)
    monkeypatch.setattr(pkgmod, "detect_manager", lambda sysd, distro=None: mgr)
    monkeypatch.setattr(layermod, "get", lambda lid: _StubLayer(lid, calls, real.get(lid)))
    return mgr, calls


def test_wizard_live_orchestration_installs_and_verifies(tmp_path, monkeypatch, capsys):
    # A real live root install (is_live=True): step 7 batch-installs every active-layer package
    # then runs each layer's install() in order; step 8 runs `bastion check` (flowcheck) and,
    # since rc=0, reports all-pass. Writes are contained under tmp_path.
    mgr, calls = _patch_orchestration(monkeypatch)
    sysd = _LiveFake(tmp_path)
    wiz = wizard.Wizard(sysd, dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    # step 7: all active-layer packages handed to the manager once, layers installed in order.
    assert mgr.installed == ["l0-pkg", "l1-pkg", "l6-pkg"]
    assert calls == ["l0", "l1", "l6"]
    assert result.install_plan == ["l0-pkg", "l1-pkg", "l6-pkg"]
    # step 8: flowcheck ran and passed.
    out = capsys.readouterr().out
    assert "running bastion check" in out and "all flows pass" in out


def test_wizard_live_l6_degraded_never_skipped(tmp_path, monkeypatch, capsys):
    # M5b: L6 (net-rollback / deadman) is HARD-EXCLUDED from skipping — even with its binary missing it
    # still installs, reported as DEGRADED (not skipped). Here l6-pkg is vendor-only and stays missing.
    mgr, calls = _patch_orchestration(monkeypatch, missing=("l6-pkg",), repo_unavailable=("l6-pkg",))
    sysd = _LiveFake(tmp_path)
    wiz = wizard.Wizard(sysd, dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    # L6 still installed (never skipped); nothing skipped.
    assert calls == ["l0", "l1", "l6"]
    gap_notes = [n for n in result.notes if "DEGRADED layers" in n]
    assert len(gap_notes) == 1
    note = gap_notes[0]
    assert "l6" in note and "l6-pkg" in note and "SKIPPED layers" not in note
    assert "install out of band: l6-pkg" in note        # repo_unavailable -> vendor hint surfaced
    assert "sudo bastion setup" in note                  # resume path
    assert not [n for n in result.notes if "skipped layers (missing binaries)" in n]


def test_wizard_m5b_skips_binary_less_layer(tmp_path, monkeypatch, capsys):
    # M5b: a skippable layer whose required binary is missing has install() NOT run — no half-config.
    # L0 (firewall) and L6 (deadman) are never skipped, so the deadman path is preserved.
    mgr, calls = _patch_orchestration(monkeypatch, missing=("l1-pkg",), repo_unavailable=("l1-pkg",))
    wiz = wizard.Wizard(_LiveFake(tmp_path), dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert calls == ["l0", "l6"]                          # l1 SKIPPED, l0/l6 still installed
    skip_notes = [n for n in result.notes if "skipped layers (missing binaries)" in n]
    assert len(skip_notes) == 1 and "l1" in skip_notes[0]
    assert any("SKIPPED layers" in n and "l1" in n for n in result.notes)


def test_wizard_m5b_l0_never_skipped(tmp_path, monkeypatch):
    # M5b: L0 is NEVER skipped even if its binary is missing (a firewall-less box is worse than a
    # loud install failure) — it installs; a real nftables failure would ABORT (exception path).
    mgr, calls = _patch_orchestration(monkeypatch, missing=("l0-pkg",), repo_unavailable=())
    wiz = wizard.Wizard(_LiveFake(tmp_path), dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert "l0" in calls                                  # L0 installed, not skipped
    assert not [n for n in result.notes if "skipped layers (missing binaries)" in n]


def test_wizard_m5b_layers_to_skip_cascade_and_exclusions(tmp_path, monkeypatch):
    # M5b unit: a skipped L1 cascades to its dependents (l2/l3); l0/l6 never skip; mgr None => nothing.
    mgr, _calls = _patch_orchestration(monkeypatch, missing=("l1-pkg",))
    wiz = wizard.Wizard(_LiveFake(tmp_path), dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    config = {"machine": {"layers": "l0,l1,l2,l3,l6", "distro": "arch"},
              "interfaces": {}, "network": {}}
    skip = wiz._layers_to_skip(config, mgr)
    assert "l1" in skip and "l2" in skip and "l3" in skip   # l1 missing -> l2/l3 cascade
    assert "l0" not in skip and "l6" not in skip            # hard-excluded
    assert wiz._layers_to_skip(config, None) == {}          # no manager -> prove nothing, skip nothing


def test_wizard_m5b_partial_layer_not_skipped(tmp_path, monkeypatch):
    # M5b (regression #2, caught live on Debian): a layer with MULTIPLE required packages where SOME
    # are present is NOT skipped — only a WHOLLY binary-less layer skips. A coarse whole-L5 skip when
    # only the vendor-only zerotier-one is missing would drop the working WireGuard tunnel.
    from bastion.setup import pkg as pkgmod
    import bastion.layers as layermod

    class _Multi:
        name = "l5"; prerequisites = ("l0",)
        packages = ("wireguard-tools", "zerotier-one")
        def required_packages(self, config):
            return self.packages
    monkeypatch.setattr(layermod, "get", lambda lid: _Multi() if lid == "l5" else None)
    wiz = wizard.Wizard(_LiveFake(tmp_path), dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    cfg = {"machine": {"layers": "l0,l5", "distro": "arch"}, "interfaces": {}, "network": {}}
    # wg present, zt (vendor-only) missing -> partial -> NOT skipped (install() self-degrades)
    assert "l5" not in wiz._layers_to_skip(cfg, _FakeMgr(missing_pkgs=("zerotier-one",)))
    # both missing -> wholly binary-less -> skipped
    assert "l5" in wiz._layers_to_skip(cfg, _FakeMgr(missing_pkgs=("wireguard-tools", "zerotier-one")))


def test_l5_required_packages_config_aware():
    # M-A fix: L5's required packages track the configured ifaces, so a WG-only edge does NOT flag/skip
    # on the vendor-only zerotier-one (and a VPN-less L5 needs nothing).
    from bastion.layers.l5_vpn import L5Vpn
    l5 = L5Vpn()
    wg_only = {"interfaces": {"wg_server_iface": "wg0", "zt_iface": ""}}
    assert l5.required_packages(wg_only) == ("wireguard-tools",)
    zt_only = {"interfaces": {"wg_server_iface": "", "wg_vps_iface": "", "zt_iface": "zt0"}}
    assert l5.required_packages(zt_only) == ("zerotier-one",)
    assert l5.required_packages({"interfaces": {}}) == ()   # no VPN ifaces -> nothing needed


def test_wizard_live_no_gap_note_when_all_satisfied(tmp_path, monkeypatch):
    # No missing packages -> no gap note at all (the common case must stay quiet).
    _mgr, calls = _patch_orchestration(monkeypatch)            # missing=() default
    wiz = wizard.Wizard(_LiveFake(tmp_path), dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert calls == ["l0", "l1", "l6"]
    assert not [n for n in result.notes if "package gaps" in n]
    # machine.conf still written under the staged root (step 6 unchanged).
    assert (tmp_path / "etc/bastion/machine.conf").is_file()


def test_wizard_live_verify_flags_failed_check(tmp_path, monkeypatch, capsys):
    # When flowcheck fails (rc!=0), step 8 surfaces it and records a note (operator-visible).
    _patch_orchestration(monkeypatch)
    sysd = _LiveFake(tmp_path, flowcheck_rc=1)
    wiz = wizard.Wizard(sysd, dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    result = wiz.run()
    assert any("bastion check reported failures" in n for n in result.notes)
    assert "FAILED" in capsys.readouterr().out


def test_wizard_staged_root_stays_preview(tmp_path, monkeypatch, capsys):
    # --root staging (not is_live) must NOT install packages or run layers — preview only.
    mgr, calls = _patch_orchestration(monkeypatch)
    sysd = edge_system(live=False)
    sysd.root = tmp_path
    wiz = wizard.Wizard(sysd, dry_run=False, profile="full-edge",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    wiz.run()
    assert mgr.installed is None and calls == []
    assert "install command (preview)" in capsys.readouterr().out


def test_generate_apply_aborts_on_incomplete_conf(tmp_path, capsys):
    # The defensive guard: if a config can't resolve every template, step 6 ABORTS before writing
    # — never a half-resolved machine.conf on disk. (Normal flow can't trigger this because the
    # example-skeleton overlay backfills every key; exercise the guard directly with a bare conf.)
    sysd = edge_system(live=False)
    sysd.root = tmp_path
    wiz = wizard.Wizard(sysd, dry_run=False, profile="full-edge",
                        assume_defaults=True, example_conf=str(EXAMPLE))
    incomplete = {"machine": {"mode": "edge", "layers": "l0,l1,l2,l3,l4,l5,l6"}}
    written, notes = wiz._generate_apply(incomplete, "edge")
    assert written == []
    assert any("aborted" in n for n in notes)
    assert not (tmp_path / "etc/bastion/machine.conf").exists()
    assert "ABORT" in capsys.readouterr().out


# --- B8: input validation (typo-catching at the wizard boundary) ----------
def test_validators_accept_valid_reject_garbage():
    assert wizard._v_cidr("192.168.1.0/24") and not wizard._v_cidr("192.168.1.0/99")
    assert wizard._v_ip("10.0.0.1") and not wizard._v_ip("10.0.0.300")
    assert wizard._v_port("65535") and not wizard._v_port("0") and not wizard._v_port("70000")
    assert wizard._v_hosts("1.2.3.4, 5.6.7.0/24") and not wizard._v_hosts("1.2.3.4, nope")
    assert wizard._v_iface("eth0") and not wizard._v_iface("eth 0") and not wizard._v_iface("x" * 16)
    # blank is always accepted — the caller/skeleton decides whether unset is allowed.
    assert wizard._v_ip("") and wizard._v_cidr("") and wizard._v_hosts("") and wizard._v_port("")


def test_parse_overrides_rejects_typed_garbage():
    for bad in ("lan_cidr=not-a-cidr", "lan_ip=999.1.1.1", "gateway=10.0.0.300",
                "ssh_port=70000", "trusted_hosts=10.0.0.2,nope"):
        with pytest.raises(ValueError):
            wizard.parse_overrides([bad])


def test_parse_overrides_accepts_valid_typed():
    out = wizard.parse_overrides(["lan_cidr=192.168.5.0/24", "lan_ip=192.168.5.1",
                                  "gateway=192.168.5.254", "ssh_port=2222",
                                  "trusted_hosts=10.0.0.2,10.0.0.0/24"])
    assert out["lan_cidr"] == "192.168.5.0/24" and out["ssh_port"] == "2222"


def test_ask_validated_reprompts_until_valid():
    answers = iter(["999.999.0.0/24", "192.168.9.0/24"])
    w = wizard.Wizard(edge_system(), assume_defaults=False, example_conf=str(EXAMPLE),
                      inp=lambda p: next(answers), out=lambda *a: None)
    assert w._ask_validated("LAN subnet", "", wizard._v_cidr, "a CIDR") == "192.168.9.0/24"


# --- C1: final review/confirm screen --------------------------------------
def _confirm_wiz(inp, *, dry_run=False, assume=False):
    return wizard.Wizard(edge_system(), dry_run=dry_run, assume_defaults=assume,
                         example_conf=str(EXAMPLE), inp=inp, out=lambda *a: None)


def test_confirm_step_no_aborts():
    assert _confirm_wiz(lambda p: "n")._confirm_step(state.load_conf(EXAMPLE), "edge", "full-edge") is False


def test_confirm_step_yes_proceeds():
    assert _confirm_wiz(lambda p: "y")._confirm_step(state.load_conf(EXAMPLE), "edge", "full-edge") is True


def test_confirm_step_default_is_no():
    assert _confirm_wiz(lambda p: "")._confirm_step(state.load_conf(EXAMPLE), "edge", "full-edge") is False


def test_confirm_step_dry_run_never_prompts():
    seen = []
    w = _confirm_wiz(lambda p: seen.append(p) or "n", dry_run=True)
    assert w._confirm_step(state.load_conf(EXAMPLE), "edge", "full-edge") is True
    assert seen == []


def test_run_aborts_before_writing_when_confirm_declined(monkeypatch):
    # _confirm_step returns before step-6 generate, so nothing is written even on root == /.
    w = wizard.Wizard(edge_system(), dry_run=False, assume_defaults=True, example_conf=str(EXAMPLE),
                      out=lambda *a: None)
    monkeypatch.setattr(w, "_confirm_step", lambda *a: False)
    res = w.run()
    assert res.written == []
    assert any("aborted at the confirmation" in n for n in res.notes)


# --- A4: honor an existing machine.conf on re-run -------------------------
def test_merge_conf_overlay_wins_base_fills_gaps():
    base = {"ai": {"depth": "regular", "model": "x"}, "machine": {"mode": "edge"}}
    overlay = {"ai": {"depth": "expert"}, "ports": {"ssh": "2200"}}
    out = wizard.Wizard._merge_conf(base, overlay)
    assert out["ai"]["depth"] == "expert"      # overlay wins
    assert out["ai"]["model"] == "x"           # base fills the gap
    assert out["ports"]["ssh"] == "2200"       # new section carried over
    assert out["machine"]["mode"] == "edge"


def test_existing_ai_depth_survives_rerun(tmp_path):
    # A hand-edited [ai] depth (the wizard never prompts for it) must not silently revert to the
    # skeleton default (regular) on a re-run — A4 overlays the existing conf into the base.
    p = tmp_path / "etc" / "bastion" / "machine.conf"
    p.parent.mkdir(parents=True)
    p.write_text("[machine]\nmode = edge\n[ai]\ndepth = expert\n")
    s = edge_system()
    s.root = tmp_path
    w = wizard.Wizard(s, dry_run=True, profile="full-edge", assume_defaults=True,
                      example_conf=str(EXAMPLE), out=lambda *a: None)
    assert w._load_existing_conf()["ai"]["depth"] == "expert"
    res = w.run()
    assert res.config["ai"]["depth"] == "expert"


# --- A6: staged/dry preview still reports a live host firewall conflict ----
def test_install_step_reports_host_firewall_in_dry_run():
    s = edge_system()
    s._have = set(s._have) | {"ufw"}          # unit_active("ufw") -> True
    s._cmds[("ufw", "status")] = "Status: active\n"   # ...and genuinely enforcing
    lines: list[str] = []
    w = wizard.Wizard(s, dry_run=True, assume_defaults=True, example_conf=str(EXAMPLE),
                      out=lambda *a: lines.append(" ".join(str(x) for x in a)))
    cfg = wizard.build_machine_conf(detect.detect(s), "full-edge", {}, state.load_conf(EXAMPLE))
    _plan, notes = w._install_step(cfg, "edge")
    assert any("ufw" in n for n in notes)
    assert any("ufw is active" in line for line in lines)


# --- D5: --bootstrap soft-recovery ----------------------------------------
def test_bootstrap_shows_diff_and_distrusts_conf(tmp_path):
    # Current conf claims ssh 9999 (the lockout) and ai.depth=expert; detection says ssh 1122.
    p = tmp_path / "etc" / "bastion" / "machine.conf"
    p.parent.mkdir(parents=True)
    p.write_text("[machine]\nmode = edge\n[ports]\nssh = 9999\n[ai]\ndepth = expert\n")
    s = edge_system()
    s.root = tmp_path
    lines: list[str] = []
    w = wizard.Wizard(s, dry_run=True, profile="full-edge", assume_defaults=True, bootstrap=True,
                      example_conf=str(EXAMPLE), out=lambda *a: lines.append(" ".join(str(x) for x in a)))
    res = w.run()
    # the diff surfaces the stale ssh port (the lockout culprit)
    assert any("conf=9999" in l and "detected=1122" in l for l in lines)
    # bootstrap does NOT overlay the old conf, so a non-prompted hand-edit reverts to the skeleton
    assert res.config["ai"]["depth"] == "regular"
    # and the fresh conf carries the detected ssh port, not the stale one
    assert res.config["ports"]["ssh"] == "1122"


def test_non_bootstrap_preserves_conf_default(tmp_path):
    # Contrast: WITHOUT --bootstrap, A4 overlay keeps the hand-edited ai.depth.
    p = tmp_path / "etc" / "bastion" / "machine.conf"
    p.parent.mkdir(parents=True)
    p.write_text("[machine]\nmode = edge\n[ai]\ndepth = expert\n")
    s = edge_system()
    s.root = tmp_path
    w = wizard.Wizard(s, dry_run=True, profile="full-edge", assume_defaults=True,
                      example_conf=str(EXAMPLE), out=lambda *a: None)
    assert w.run().config["ai"]["depth"] == "expert"


# --- B1: install transaction with auto-rollback on L0 failure -------------
class _FailLayer(_StubLayer):
    def install(self, ctx):
        raise RuntimeError("boom")


def _patch_fail_l0(monkeypatch):
    import bastion.layers as layermod
    from bastion.setup import pkg as pkgmod
    real = dict(layermod.REGISTRY)
    calls: list[str] = []
    monkeypatch.setattr(pkgmod, "detect_manager", lambda sysd, distro=None: _FakeMgr())
    monkeypatch.setattr(layermod, "get",
                        lambda lid: (_FailLayer(lid, calls, real.get(lid)) if lid == "l0"
                                     else _StubLayer(lid, calls, real.get(lid))))
    return calls


class _SnapFake(_LiveFake):
    """Records bash net-snapshot/net-rollback invocations and returns rc 0 for them."""
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.ran: list[tuple] = []

    def run(self, *args, capture=True):
        self.ran.append(args)
        if len(args) >= 2 and str(args[1]).endswith(("net-snapshot", "net-rollback")):
            return subprocess.CompletedProcess(args, 0, "", "")
        return super().run(*args, capture=capture)


def test_l0_failure_aborts_and_auto_rolls_back(tmp_path, monkeypatch):
    calls = _patch_fail_l0(monkeypatch)
    sysd = _SnapFake(tmp_path)
    wiz = wizard.Wizard(sysd, dry_run=False, profile="minimal-endpoint",
                        assume_defaults=True, example_conf=str(EXAMPLE), out=lambda *a: None)
    res = wiz.run()
    # snapshot taken pre-install, l0 raised → rollback ran, later layers never attempted.
    assert any("net-snapshot" in " ".join(str(x) for x in a) for a in sysd.ran)
    assert any("net-rollback" in " ".join(str(x) for x in a) for a in sysd.ran)
    assert calls == []                                   # no layer install recorded (l0 raised first)
    assert any("l0 install failed" in n for n in res.notes)
    assert any("auto-rolled back" in n for n in res.notes)
