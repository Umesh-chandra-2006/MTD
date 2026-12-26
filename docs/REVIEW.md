# Strict review of the paper

Date: 26 Dec 2026. Written by the same assistant that built the system, so it does not replace a real reviewer (D6).
No comments from the senior reviewer had arrived when this was written.

## Fixed

| # | Problem | Fix |
|---|---|---|
| 1 | No mention of risk-based authentication, although our strongest rival (E5) is exactly that | New paragraph and two references |
| 2 | The 1998 paper was known from its abstract only | Read in full, related work and limits corrected |
| 3 | Table III showed 0 for account thieves even without a defence, which looks like safety | Explained: the script only strikes after release |
| 4 | Price scripts are 45% of diverted innocents, not stated | Stated, with recovery without them, marked as after the fact |
| 5 | No reason given for why behaviour evidence failed | The frozen weights show it: steady good behaviour points towards an attacker |
| 6 | "No difference" without saying how large a difference is still possible | Upper end of the interval now in the text |
| 7 | Which intervals are corrected for multiple comparisons was unclear | Stated |
| 8 | Ten references lacked pages, venue or full author lists | Completed from publisher, university or proceedings pages |

## Not fixed

| # | Problem | What it would take |
|---|---|---|
| 1 | The 2006 DAIS article is unread | A library copy. If it tests the release decision, the claim must shrink |
| 2 | The same team wrote the users, the attackers and the defence | People or recorded traffic from outside. New experiment, needs approval |
| 3 | The strict 2% limit forces the lawyer to copy the step-up check, so H3 was hard to win by design | A comparison at several fixed error levels, planned in advance on new test data. Needs approval |
| 4 | The thief's harm is measured only by transfers, not by data read | A new goal and new test data. Needs approval |
| 5 | One small shop | A second application. Needs approval |
| 6 | Four cluster repeats, 160 sessions: too few to show H4 by its upper bound | About 300 sessions with no breakage would give a bound of 1.0%. Needs a new run and approval |
| 7 | Authors, affiliations and venue are missing | The owner. The draft uses the standard IEEE conference format, 5 pages. Page limits differ by venue |
| 8 | Volume of the 2014 Falahiazar article was not confirmed by a second source, only its year and pages | Check the journal page |

The test data has been opened. Any new experiment needs a new, unopened test set and a plan written first.
