# Deviations and choices made after SPEC.md v2

Every change of plan goes here with its date and reason.

| # | Date | Change or choice | Reason | Results seen at that time? |
|---|---|---|---|---|
| D-1 | 2026-12-26 | T4 is split. **T4** has no account. **T4r** registered its own account and can pass a step-up as itself. H2 is judged on T4 and T8 as written, and T4r is always reported beside them | A step-up proves who someone is, not that they are harmless. The spec did not say if T4 has an account. Hiding this case would make every step-up arm look safer than it is | No |
| D-2 | 2026-12-26 | The recovery route for denied and locked sessions is switched off in all experiment arms, and tested separately | It is a second way out of the decoy and would blur the comparison of release rules, above all for E2 | No |
| D-3 | 2026-12-26 | Journals are discarded at once on denial (retention of zero) | Nothing needs them afterwards, and keeping less user data is safer | No |
| D-4 | 2026-12-26 | Attackers are assumed to know at once when they are diverted and released | Worst case. A real attacker would have to work it out | No |
