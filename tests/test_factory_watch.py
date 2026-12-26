import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
from local_factory import factory_watch as fw  # noqa: E402
from local_factory.health import Health  # noqa: E402

T0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)   # 06:30 IST: before the daily summary


@pytest.fixture
def world(tmp_path):
    class World:
        now, age, http, error, online, jobs, sent = T0, 600, 200, "", True, [], []
        log = tmp_path / "p.log"

        def tick(self, minutes=10):
            self.now += timedelta(minutes=minutes)

            def send(token, chat, text):
                assert (token, chat) == ("t", "7")
                if self.online:
                    self.sent.append(text)
                return self.online
            watch = fw.Watch(tmp_path, self.now, send, lambda url, now: Health(self.http, self.age, None, None, self.error), lambda: self.jobs, self.log)
            watch.tick()
            watch.close()
            new, self.sent = self.sent, []
            return [t.split("\n")[0].replace("[CDB factory]", "") for t in new]
    (tmp_path / "phone.json").write_text('{"token": "t", "chat": 7}')
    w = World()
    w.log.write_text("[2026-12-26T00:30:00Z] DONE count=1\n")
    return w


def test_limit_is_the_contract():
    assert json.loads((ROOT / "config/public_freshness_contract.json").read_text())["max_public_manifest_age_hours"] * 3600 == fw.MAX_AGE


def test_quiet_when_all_is_well_then_one_summary_a_day(world):
    assert world.tick() == [] and world.tick() == []
    world.now = T0.replace(hour=3, minute=20)
    out = world.tick(12)
    assert out[-1] == "[INFO] Daily summary: the watcher is running" and world.tick() == []


def test_feed_age_steps_repeat_and_recovery(world):
    world.tick()
    world.age = 2.5 * 3600
    assert world.tick() == ["[WARN] The live feed is 2.5 h old"] and world.tick() == []
    world.age = 4.5 * 3600
    assert world.tick() == ["[CRITICAL] The live feed is 4.5 h old"] and world.tick() == []
    world.age = 6.5 * 3600
    assert sum((world.tick() for _ in range(6)), []) == ["[CRITICAL] The live feed is 6.5 h old"]
    world.age = 60
    assert world.tick() == ["[INFO] The live feed is fresh again"] and world.tick() == []
    world.age = 2.5 * 3600
    assert world.tick() == ["[WARN] The live feed is 2.5 h old"]


@pytest.mark.parametrize("http, age, error", [(None, None, "timed out"), (503, 60, ""), (200, None, "")])
def test_one_bad_answer_is_ignored_two_are_not(world, http, age, error):
    world.http, world.age, world.error = http, age, error
    assert world.tick() == [] and world.tick() == ["[CRITICAL] The live site does not answer properly"]
    world.http, world.age, world.error = 200, 60, ""
    assert world.tick() == ["[INFO] The live site answers again"]


def test_sleep_is_reported_even_if_the_network_is_late(world):
    world.tick()
    world.online = False
    assert world.tick(60) == []
    world.online = True
    assert world.tick() == ["[WARN] The computer slept or was off for 1.0 h"] and world.tick() == []


def test_publisher_two_failures_and_recovery(world):
    with world.log.open("a") as f:
        f.write("[2026-12-26T01:00:00Z] FATAL r2 upload failed\n")
    assert world.tick() == []
    with world.log.open("a") as f:
        f.write("[2026-12-26T01:10:00Z] START x\n[2026-12-26T01:11:00Z] FATAL r2 upload failed\n")
    assert world.tick() == ["[CRITICAL] The publisher failed twice in a row"]
    with world.log.open("a") as f:
        f.write("[2026-12-26T01:20:00Z] DONE count=1\n")
    assert world.tick() == ["[INFO] The publisher works again"]
    world.log.unlink()
    assert world.tick() == ["[WARN] The publisher log cannot be read"]


def test_jobs(world):
    def job(name, result=0, every=5, ago=3, running=False):
        return {"Name": name, "Running": running, "LastRun": fw.iso(world.now + timedelta(minutes=10 - ago)), "Result": result, "Every": every}
    world.jobs = [job("CDB-ok"), job("CDB-code", 21), job("CDB-late", ago=60), job("CDB-busy", 267009, ago=60, running=True), job("CDB-manual", every=None, ago=9999)]
    assert world.tick() == ["[INFO] Job needs attention: CDB-code", "[INFO] Job needs attention: CDB-late"] and world.tick() == []
    world.jobs = [job("CDB-code"), job("CDB-late")]
    assert world.tick() == ["[INFO] Job works again: CDB-code", "[INFO] Job works again: CDB-late"]


def test_setup_saves_only_after_the_right_code(tmp_path):
    token, texts = "123456789:" + "a" * 35, []

    def api(tok, method, fields=None):
        assert tok == token
        if method == "sendMessage":
            texts.append(fields["text"])
        return {"getMe": {"username": "b"}, "getUpdates": [{"message": {"chat": {"id": 5, "type": "private"}}}], "sendMessage": {}}[method]
    with pytest.raises(SystemExit):
        fw.setup(tmp_path, api, lambda _: "nope", lambda _: token)
    assert not (tmp_path / "phone.json").exists()
    fw.setup(tmp_path, api, lambda q: texts[-1][-6:] if "code" in q else "", lambda _: token)
    assert json.loads((tmp_path / "phone.json").read_text()) == {"token": token, "chat": 5}
    with pytest.raises(SystemExit):
        fw.setup(tmp_path, api, lambda _: "", lambda _: "rubbish")
