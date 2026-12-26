"""M-C: a re-run of setup keeps configured values. M-D: refuse a public endpoint with no SSH."""
from __future__ import annotations

import argparse

import pytest

from bastion import cli, state
from bastion.setup import wizard
from test_wizard import EXAMPLE, _ignore_host_conf, edge_system  # noqa: F401


def _rerun(tmp_path, conf: str, sshd="port 1122\n", profile=None, **kw):
    p = tmp_path / "etc" / "bastion" / "machine.conf"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(conf)
    s = edge_system()
    s._cmds[("sshd", "-T")] = sshd
    s.root = tmp_path
    lines: list[str] = []
    w = wizard.Wizard(s, dry_run=True, profile=profile, assume_defaults=True,
                      example_conf=str(EXAMPLE),
                      out=lambda *a: lines.append(" ".join(map(str, a))), **kw)
    return w.run().config, lines


EDGE = """[machine]
mode = edge
profile = basic-edge
layers = l0,l1
firewall_scope = cooperative
[interfaces]
lan = enp4s0
wan = enp3s0
[network]
lan_cidr = 10.0.1.0/24
lan_ip = 10.0.1.1
gateway = 192.168.1.254
dhcp_range_start = 10.0.1.200
dhcp_range_end = 10.0.1.220
trusted_hosts = 10.0.1.5
[ports]
ssh = 2222
[zones]
admin = 10.0.1.5 -> 2222
"""


def test_rerun_keeps_operator_values(tmp_path):
    cfg, _ = _rerun(tmp_path, EDGE, sshd="port 1122\nport 2222\n")
    assert cfg["ports"]["ssh"] == "2222"            # a second sshd port, not the first one listed
    assert cfg["network"]["trusted_hosts"] == "10.0.1.5"
    assert cfg["network"]["gateway"] == "192.168.1.254"
    assert cfg["network"]["dhcp_range_start"] == "10.0.1.200"
    assert cfg["machine"]["profile"] == "basic-edge"
    assert cfg["machine"]["layers"] == "l0,l1"
    assert cfg["machine"]["firewall_scope"] == "cooperative"
    assert cfg["zones"] == {"admin": "10.0.1.5 -> 2222"}


def test_rerun_replaces_an_ssh_port_sshd_left(tmp_path):
    cfg, lines = _rerun(tmp_path, EDGE)             # sshd is on 1122 only
    assert cfg["ports"]["ssh"] == "1122"
    assert any("machine.conf has ssh port 2222" in l for l in lines)


def test_rerun_clear_trusted_hosts_and_override(tmp_path):
    cfg, _ = _rerun(tmp_path, EDGE, overrides={"trusted_hosts": ""})
    assert cfg["network"]["trusted_hosts"] == ""


def test_rerun_endpoint_keeps_wg_server(tmp_path):
    conf = ("[machine]\nmode = endpoint\nprofile = minimal-endpoint\n"
            "[interfaces]\nwg_server_iface = wg0\n[network]\nwg_server_cidr = 10.9.0.0/24\n")
    cfg, _ = _rerun(tmp_path, conf, overrides={"mode": "endpoint"})
    assert cfg["interfaces"]["wg_server_iface"] == "wg0"
    assert cfg["network"]["wg_server_cidr"] == "10.9.0.0/24"


# --- M-D -------------------------------------------------------------------
def _conf(**over):
    c = {"machine": {"mode": "endpoint"}, "network": {"lan_cidr": "203.0.114.0/28"},
         "ports": {"ssh": "1111"}}
    for k, v in over.items():
        c[k] = {**c.get(k, {}), **v}
    return c


@pytest.mark.parametrize("over,closed", [
    ({}, True),
    ({"machine": {"mode": "edge"}}, False),
    ({"network": {"lan_cidr": "192.168.1.0/24"}}, False),
    ({"network": {"trusted_hosts": "198.51.100.7"}}, False),
    ({"network": {"service_ports": "80,1111"}}, False),
    ({"network": {"service_ports": "1111/udp"}}, True),
    ({"zones": {"a": "iface:wg0 -> all"}}, False),
    ({"zones": {"a": "198.51.100.7 -> 1111/tcp"}}, False),
    ({"zones": {"web": "any -> 443"}}, True),
])
def test_endpoint_ssh_closed(over, closed):
    assert state.endpoint_ssh_closed(_conf(**over)) is closed


def test_refusal_needs_a_listening_sshd_and_has_an_override(monkeypatch):
    monkeypatch.delenv("BASTION_ALLOW_NO_SSH", raising=False)
    monkeypatch.setattr(cli, "_ssh_listening", lambda port: False)
    assert cli._ssh_lockout_refusal(_conf()) is None
    monkeypatch.setattr(cli, "_ssh_listening", lambda port: True)
    assert "locks you out" in cli._ssh_lockout_refusal(_conf())
    monkeypatch.setenv("BASTION_ALLOW_NO_SSH", "1")
    assert cli._ssh_lockout_refusal(_conf()) is None


@pytest.mark.parametrize("check", [True, False])
def test_generate_refuses_before_writing(tmp_path, monkeypatch, capsys, check):
    monkeypatch.delenv("BASTION_ALLOW_NO_SSH", raising=False)
    monkeypatch.setattr(cli, "_ssh_listening", lambda port: True)
    conf = state.load_conf(EXAMPLE)
    conf["machine"].update(mode="endpoint", layers="l0")
    conf["network"].update(lan_cidr="203.0.114.0/28", trusted_hosts="")
    conf.pop("zones", None)
    path = tmp_path / "machine.conf"
    state.write_conf(conf, path)
    wrote = []
    monkeypatch.setattr(cli.Path, "write_text", lambda self, *a, **k: wrote.append(self))
    rc = cli.cmd_generate(argparse.Namespace(conf=str(path), templates=None, out=None, check=check))
    assert rc == 1 and not wrote
    assert "locks you out" in capsys.readouterr().err
