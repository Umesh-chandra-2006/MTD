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

- **G6 passed.** Run 51962838590, four repeats, 12 checks each, none failed. Raw files: `experiments/results/cluster/`.
  One scripted attack was contained and 80 of 80 diverted innocent users returned, with real components.
  An earlier green run was rejected because Falco was raising false alarms (D-14). The second run failed on the
  stricter check, the rule was fixed, and later runs pass.
  ```
  PASS attack never gets the production secret {"secret": false, "last_status": 403, "honeytoken_seen": false}
  PASS diverted innocent users return to production {"diverted": 20, "released": 20}
  PASS Falco raises no alarm on normal pods {"count": 0, "examples": []}
  ```
  (From run 51961784849, the same code. The stored run has the same checks in its result files.)
- **G7 passed** as a gate: raw data committed, analysis is one command (`make results`). The findings are mixed:
  H1 not supported, H2 supported, H3 not supported, H4 met by the measured rate but not by its upper bound.
  ```
  E5 recovery 46.5%, E6 recovery 47.9%, difference +1.4 points, interval -1.1 to 3.8, corrected p 0.295
  T4 and T8 released by E6: 0 of 500 each, upper bound 0.6%. T4r released: 500 of 500
  ```
- **G8 passed.** Results in `experiments/results/g8/`. Searching attacker: 0 of 500 released by the frozen lawyer, 54 of
  500 by the looser one. Second hostile review done, four problems fixed. Whole suite: `108 passed in 19.29s`.
- **G9 passed.** `paper/paper.pdf`, 4 pages, built with `make paper`. The build stops if the text uses a number that no
  results file provides.
- **Review pass after G9.** The 1998 paper was read in full and supports the claim. Related work on step-up checks added,
  references completed, four weak explanations fixed (`docs/REVIEW.md`, D-17). No result, setting or guarded file changed.
  The paper is now 5 pages.

**Next**
- The owner supplies authors, affiliations, venue, the 2006 article and the senior's comments. None had arrived on 26 Dec.
- Decide on the open points in `docs/REVIEW.md`. Those that need new experiments wait for approval.
- Exact next command: `make paper`.

**Blocked**
- The novelty wording cannot be final until the 2006 DAIS journal paper is read (doi:10.1016/j.jnca.2005.03.001).
- The repository is public, but CLAUDE.md and D3 say private. Only the owner should change this.
- D6: a senior security reviewer should read SPEC.md sections 3, 4 and 7 before submission.
- The tag `params-frozen` exists only where it is recreated (D-12).

**Assumptions**
- PoC checks used stand-ins for the missing operator, spinner and backend, without a cluster.
