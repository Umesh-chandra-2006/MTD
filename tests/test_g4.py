"""G4: the simulator is repeatable and measures correctly. The test-set generators are only checked for crashes."""
import pytest
from sim.world import run_world
from src.common.config import Params


def test_same_seed_same_result():
    a, b = (run_world(Params(), 5, "tune", n_users=15)[0] for _ in range(2))
    assert a == b


def test_arms_see_the_same_people():
    a = run_world(Params(arm="E2"), 3, "tune", n_users=15)[0]
    b = run_world(Params(arm="E6"), 3, "tune", n_users=15)[0]
    assert [(x["kind"], x["actor"]) for x in a] == [(x["kind"], x["actor"]) for x in b]


def test_no_defence_diverts_nobody_and_never_release_releases_nobody():
    a = run_world(Params(divert_threshold=99), 1, "tune", n_users=10)[0]
    assert not any(x["diverted"] for x in a) and any(x["goals"] for x in a)
    b = run_world(Params(arm="E2"), 1, "tune", n_users=10)[0]
    assert any(x["diverted"] for x in b) and not any(x["released"] for x in b)


def test_account_thief_never_passes_a_step_up():
    rows = [x for i in range(10) for x in run_world(Params(arm="E5"), i, "tune", n_users=0, attackers={"T8": 1})[0]]
    assert any(x["diverted"] for x in rows) and not any(x["released"] for x in rows)


def test_stuck_time_is_bounded_by_the_window():
    for x in run_world(Params(arm="E6"), 2, "tune", n_users=40)[0]:
        if x["diverted"]:
            assert 0 <= x["stuck"] <= x["window"] + 1e-6


def test_test_generators_run_without_crashing():
    """Only a crash check, on a seed that the experiment never uses. No outcome is looked at."""
    run_world(Params(divert_threshold=99), "crash-check", "test", n_users=40)
    run_world(Params(), "crash-check", "test", n_users=40)
