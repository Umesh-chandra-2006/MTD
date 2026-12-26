# Progress

**Done**
- Spec drafted, June PoC audited.
- G0 approved 26 Dec 2026. SPEC.md is now v2 with P1 to P15. Research: `docs/G0-report.md`. The mechanism is not new (1998, 2000). A narrower, empirical claim is proposed.
- SPEC.md section 2 re-run: all eleven findings hold, three added.
- **G1 passed.** A scan is diverted with no special header, a normal user is not, in process and over real HTTP.
  `.venv/bin/pytest -q tests/test_g1.py`: `18 passed`
- **G2 passed.** Same pages before and after diversion, no real password, name or address sent to the decoy, writes held.
  `.venv/bin/pytest -q tests/test_g2.py`: `15 passed`
- **G3 passed.** An innocent diverted session returns to production end to end, in process and over real HTTP.
  `.venv/bin/pytest -q`: `70 passed`. Hostile review done: eight problems found and fixed.
- **G4 passed.** Test set untouched: `experiments/results/test-opened.log` does not exist at tag `params-frozen`.
  Settings are in `experiments/configs/frozen.json`, all tuning output in `experiments/results/tuning.json`.
  On tuning data, innocent recovery is 0.655 for the lawyer (E6) and 0.687 for the step-up alone (E5), and both ask
  every diverted innocent user for a code. E3 and E4 cannot meet the 2% limit at any setting tried.
  The frozen E6 and E6-strict are the same setting.
- **G5 passed.** Failover keeps logins and diversions and shuts out the old funnel. 20 rotations at once never exceed the
  cap of 3. Five rotations under load broke no request.
  `.venv/bin/pytest -q tests/test_g5.py`: all pass (whole suite: `101 passed`).

**Next**
- G6: the same system on a kind cluster in GitHub Actions.

**Blocked**
- Nothing blocks G6.
- The novelty wording cannot be final until the 2006 DAIS journal paper is read.
- The repository is public, but CLAUDE.md and D3 say private. Only the owner should change this.

**Assumptions**
- The 1998 paper is described from its abstract and from the later papers that cite it.
- PoC checks used stand-ins for the missing operator, spinner and backend, without a cluster.
