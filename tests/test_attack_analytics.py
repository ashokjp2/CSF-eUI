import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from csf_backend import attack_analytics


def test_kernel_blocking_state_is_not_an_attack(tmp_path, monkeypatch):
    log = tmp_path / "syslog"
    log.write_text(
        "2026-11-29T04:42:10.818418+00:00 app kernel: docker0: "
        "port 1(veth123) entered blocking state\n"
        "Nov 29 04:42:11 app lfd[1]: *Blocked in csf* 192.0.2.10 (US/example)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(attack_analytics, "LOG_FILES", [str(log)])
    monkeypatch.setattr(attack_analytics, "_lookup_countries", lambda ips: {})

    result = attack_analytics.get_analytics(hours=24)

    assert result["total_attacks"] == 1
    assert result["unique_ips"] == 1
    assert result["top_ips"][0]["ip"] == "192.0.2.10"
    assert result["attack_types"] == [{"type": "Other Block", "count": 1}]
