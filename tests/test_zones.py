"""The OT side and the IT side guard keep separate audit logs."""
import json
from pathlib import Path

import pytest
import yaml

from guard import audit, modbus, rx, tx

ROOT = Path(__file__).resolve().parent.parent


def events(base, zone):
    path = base / zone / "audit" / "events.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


@pytest.mark.parametrize("module, zone, other", [(tx, "ot", "idmz"), (modbus, "ot", "idmz"), (rx, "idmz", "ot")])
def test_each_side_writes_only_its_own_log(policy, tmp_path, module, zone, other):
    module.audit_event("TEST", "WRITTEN")
    assert [e["zone"] for e in events(tmp_path, zone)] == [zone]
    assert events(tmp_path, other) == []
    assert not (tmp_path / "audit").exists()


def test_unknown_zone_is_refused(policy):
    with pytest.raises(ValueError):
        audit.emit("it", "TEST", "WRITTEN")


def test_compose_shares_no_volume_between_zones():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]

    def volumes(name):
        return {v.split(":")[0] for v in services[name].get("volumes", [])}

    assert volumes("tx") == volumes("scenario") == {"ot-data"}
    assert volumes("rx") == {"guard-data"}
    assert volumes("it-receiver") == {"it-data"}
    assert all(v.endswith(":ro") for v in services["dashboard"]["volumes"])
