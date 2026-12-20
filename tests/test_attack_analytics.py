import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from csf_backend import attack_analytics


def _syslog(hours_ago):
    return (datetime.now() - timedelta(hours=hours_ago)).strftime("%b %d %H:%M:%S")


def _iso(hours_ago):
    return (datetime.now().astimezone() - timedelta(hours=hours_ago)).isoformat()


def test_kernel_blocking_state_is_not_an_attack(tmp_path, monkeypatch):
    log = tmp_path / "syslog"
    log.write_text(
        f"{_iso(0)} app kernel: docker0: "
        "port 1(veth123) entered blocking state\n"
        f"{_syslog(0)} app lfd[1]: *Blocked in csf* 192.0.2.10 (US/example)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(attack_analytics, "LOG_FILES", [str(log)])
    monkeypatch.setattr(attack_analytics, "_lookup_countries", lambda ips: {})

    result = attack_analytics.get_analytics(hours=24)

    assert result["total_attacks"] == 1
    assert result["unique_ips"] == 1
    assert result["top_ips"][0]["ip"] == "192.0.2.10"
    assert result["attack_types"] == [{"type": "Other Block", "count": 1}]


def test_period_limits_every_figure(tmp_path, monkeypatch):
    """24 Hours, 3 Days and 7 Days must give different totals, not only a different chart."""
    log = tmp_path / "lfd.log"
    log.write_text(
        f"{_syslog(2)} app lfd[1]: *Blocked in csf* 192.0.2.1 (US/x)\n"
        f"{_iso(50)} app lfd[1]: *Blocked in csf* 192.0.2.2 (DE/x)\n"
        f"{_syslog(120)} app lfd[1]: *Blocked in csf* 192.0.2.3 (FR/x)\n"
        f"{_syslog(400)} app lfd[1]: *Blocked in csf* 192.0.2.4 (NL/x)\n"
        "no timestamp lfd: *Blocked in csf* 192.0.2.5 (BG/x)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(attack_analytics, "LOG_FILES", [str(log)])
    monkeypatch.setattr(attack_analytics, "_lookup_countries", lambda ips: {})

    totals = {h: attack_analytics.get_analytics(hours=h) for h in (24, 72, 168)}

    assert [totals[h]["total_attacks"] for h in (24, 72, 168)] == [1, 2, 3]
    assert [t["ip"] for t in totals[24]["top_ips"]] == ["192.0.2.1"]
    assert {c["code"] for c in totals[168]["top_countries"]} == {"US", "DE", "FR"}
    assert sum(h["count"] for h in totals[72]["hourly"]) == 2
