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

**Next**
- G4: traffic, simulation, tuning, then freeze and tag.

**Blocked**
- Nothing blocks G4.
- The novelty wording cannot be final until the 2006 DAIS journal paper is read.
- The repository is public, but CLAUDE.md and D3 say private. Only the owner should change this.

**Assumptions**
- The 1998 paper is described from its abstract and from the later papers that cite it.
- PoC checks used stand-ins for the missing operator, spinner and backend, without a cluster.
