# Deviations and choices made after SPEC.md v2

Every change of plan goes here with its date and reason.

| # | Date | Change or choice | Reason | Results seen at that time? |
|---|---|---|---|---|
| D-1 | 2026-12-26 | T4 is split. **T4** has no account. **T4r** registered its own account and can pass a step-up as itself. H2 is judged on T4 and T8 as written, and T4r is always reported beside them | A step-up proves who someone is, not that they are harmless. The spec did not say if T4 has an account. Hiding this case would make every step-up arm look safer than it is | No |
| D-2 | 2026-12-26 | The recovery route for denied and locked sessions is switched off in all experiment arms, and tested separately | It is a second way out of the decoy and would blur the comparison of release rules, above all for E2 | No |
| D-3 | 2026-12-26 | Journals are discarded at once on denial (retention of zero) | Nothing needs them afterwards, and keeping less user data is safer | No |
| D-4 | 2026-12-26 | Attackers are assumed to know at once when they are diverted and released | Worst case. A real attacker would have to work it out | No |
| D-5 | 2026-12-26 | Innocent users show their odd habit one to three times per visit, not without end. Scripts still repeat theirs | Realism. Nobody opens a folder of dead bookmarks every 40 seconds for ten minutes | Tuning set only |
| D-6 | 2026-12-26 | Bail seekers wait as long as the release rule needs | An attacker who knows the rule would. Otherwise a long timeout looks safe when it is not | Tuning set only |
| D-7 | 2026-12-26 | T4r is left out when evidence weights are estimated and when settings are chosen, and is always reported | Follows from D-1: a registered attacker who behaves well looks the same as a customer, so including it would only teach the lawyer to release nobody | Tuning set only |
| D-8 | 2026-12-26 | Settings are chosen by the upper 95% bound over first sessions of 400 independent attackers, not by the raw rate | H2 is judged on that bound, so the choice should be too | Tuning set only |
| D-9 | 2026-12-26 | Fixed a step-up bug that ignored typed credentials when another account was logged in, then tuned again | It made E5, the main rival, look worse than it is | Tuning set only |
| D-10 | 2026-12-26 | Bad signs (payloads, odd paths, bait, failed logins, many accounts) can never add evidence for release | The tuned weights said one attack payload is typical of customers, which an attacker could exploit. SPEC.md section 7 lists these as signs towards denial | Tuning set only |
| D-11 | 2026-12-26 | Added E6-strict, the best E6 setting with no wrongful release on tuning data, and compare it with E5 in H3 | H3 asks for the same wrongful release rate, and E5 releases no T4 or T8. Comparing a looser E6 with E5 would be unfair | Tuning set only |
| D-12 | 2026-12-26 | The tag `params-frozen` could not be pushed from this environment (GitHub answered 403). It marks commit `5873682067c5d434646219aa9971118f18c24dc8`. To recreate it: `git tag params-frozen 5873682067c5d434646219aa9971118f18c24dc8` | Access limit of the build environment | No test results |
| D-13 | 2026-12-26 | Added `sim/posthoc.py`, an exploratory check of why the exploit attacker does better when denials expire. It uses tuning traffic only and is not one of the planned tests | The planned analysis showed it, but could not explain it | Yes. Marked as exploratory everywhere |
| D-14 | 2026-12-26 | The Falco rule was corrected after the cluster test showed hundreds of false alarms from kind's container-start scripts. The first green cluster run is not used for the breach claim | The first check could pass for the wrong reason | Cluster results only. No simulation setting changed |
| D-15 | 2026-12-26 | E7 (E6 plus rotation) is measured on the cluster only | Rotation has no meaning in the simulator, which has no network | No simulation result depends on it |
| D-16 | 2026-12-26 | The cluster numbers in the paper come from the run after run 51961784849, whatever it shows. That run passed every check in four repeats, but its result files sit on a host this environment cannot reach. The workflow now also prints them, with a checksum, in its log | Raw data has to be in the repository. The rerun was decided for access only, not because of any value | Yes, the printed summary of the earlier run |
