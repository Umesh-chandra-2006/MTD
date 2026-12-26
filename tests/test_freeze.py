"""The experiment must refuse to open test data when settings are not frozen."""
import subprocess, sys
import pytest
import sim.experiment as x


def test_refuses_without_the_tag(monkeypatch):
    monkeypatch.setattr(x, "TAG", "no-such-tag")
    with pytest.raises(SystemExit, match="Refused"):
        x.guard()


def test_refuses_when_code_differs(monkeypatch):
    monkeypatch.setattr(x, "TAG", "HEAD")
    real = subprocess.run

    def fake(cmd, **k):
        return subprocess.CompletedProcess(cmd, 0, " src/gateway/gate.py | 1 +", "") if cmd[1] == "diff" else real(cmd, **k)
    monkeypatch.setattr(x.subprocess, "run", fake)
    with pytest.raises(SystemExit, match="differ"):
        x.guard()
