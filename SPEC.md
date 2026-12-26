# MTD self-healing defence: build spec

Status: v2, 26 Dec 2026. Approved by Umesh with changes P1 to P15 from `docs/G0-report.md` and the defaults in section 13.

Order of authority when documents disagree: this file, then `docs/literature-review.docx`, then `docs/MTD_System_Documentation_v4.docx`, then `legacy/mtd-poc`.

## 1. Question and claim

**Research question.** When a legitimate user is wrongly diverted to a decoy, can a bail evaluator (the "lawyer") return them to production quickly, without releasing attackers?

**Origin.** Isolating a suspicious user, watching them, and merging their work back if they are innocent is due to Jajodia, Liu and McCollum (ACSAC 1998) and Liu, Jajodia and McCollum (Journal of Computer Security, 2000). We do not claim that mechanism. Their work takes the finding of innocence as an input. We study that finding.

**What we test, not assume.** For web sessions diverted to a decoy, we define a release rule that uses evidence gathered after diversion. We measure how many innocent users it recovers, how fast, and how many attackers it wrongly releases, including attackers who know the rule and try to be released. We compare it with never releasing, releasing after a timeout, a second threshold, and a step-up check alone.

Never write "first". The novelty wording stays provisional until Liu, Wang and Li (JNCA 29(4), 2006) has been read.

Everything else in the system (moving targets, decoys, rotation, commander) is known engineering that makes the test realistic. Describe it that way in the paper.

**Why this gap.** arXiv 2611.07611 keeps misjudged clients in its shadow copy, says operators should have a way to release them, and does not describe or test one. The database isolation papers describe release but we found no measurement of the release decision. "Not found" is not "does not exist". Search limits are in `docs/G0-report.md`.

## 2. What the June PoC really does

Checked by running the code on 26 Dec 2026. Treat `legacy/mtd-poc` as a sketch, not a base.

| # | Finding | Evidence | Consequence |
|---|---|---|---|
| A1 | Detection is not real. The clone picks its signals from an `X-MTD-Profile` header sent by the client. | 50 rapid requests to bad paths with no header: 0 diverted. Every client without the header gets the same fixed score, 0.075. | Write real signal collection. |
| A2 | The clone never calls the lawyer. Only `demo.py` does, with typed-in values. | After a real diversion, `/verdict/<id>` returns `not_found`. | Wire the diversion event to the lawyer. |
| A3 | The clone's payload leaves out `prior_legitimate_sessions`, so the lawyer would read 0. | With history 0, all 179,499 diverted random cases were denied. | Fix the event schema. |
| A4 | The lawyer can barely approve anyone. Without a hard signal, the five soft signals only reach the 0.50 threshold when all are at maximum. | With 50 prior sessions, 9,623 of 179,499 (5.4%) random diverted cases were approved. About 4.2% with 5 to 9 prior sessions. Almost every approval contains a weak hard signal. Uniform random inputs, not realistic traffic. | Replace the rules (section 7). |
| A5 | The "borderline" user the lawyer was meant for scores 0.255 and is never diverted. | Ran `build_borderline_signals`. | Recalibrate on tuning data. |
| A6 | Release does not exist. The commander posts to `/release`, which the funnel does not have. | Returns 404. | Build it. |
| A7 | The passive funnel discards the state it receives, and there is no promotion code. | `/sync` returns 200, then `/sessions` is empty. | Build real failover. |
| A8 | A diverted attacker gets an error. The sandbox has no listener or Service. | Attacker request returns 503; normal request returns 200. Tested without a cluster; the manifests agree. | Diversion is obvious. Needs a responding decoy. |
| A9 | Operator, Central and the firewall image are referenced but missing. Only the clone has a Dockerfile, though the README names others. | File listing. | The system cannot be deployed as it is. |
| A10 | `demo.py` prints "Claims validated" whatever happens. Steps 7 to 9 are mostly fixed text. | Read the source. | **Never use its output as a result or a figure.** |
| A11 | Every diversion triggers a SPIN, and the wave cap is not checked before spinning. | Ran it: 10 diversions caused 10 SPIN commands with the cap at 3. | An attacker could exhaust resources. Enforce the cap first. |
| A12 | Anyone who can reach the lawyer can write their own verdict. | Invented numbers posted to `/divert` returned APPROVED. | Authenticate internal calls. |
| A13 | Any client can read every session's score. | `/_mtd/sessions` on the public port returned 200. | No debug pages on public ports. |
| A14 | Anyone who can reach the funnel's control port can redirect all traffic. | Unauthenticated POST to `/backend` returned 200. | Authenticate control calls. |

## 3. Threat model

**Protected:** a small web app with login, a data API and state-changing actions, running on Kubernetes.

**Attackers**

| ID | Attacker | Behaviour |
|---|---|---|
| T1 | Scanner | Fast port and path scanning |
| T2 | Exploiter | Injection attempts, known-bad payloads |
| T3 | Credential tester | Slow login guessing |
| T4 | Bail seeker | Knows the lawyer and its full rule. Acts normal once diverted, to be released, and tries repeatedly |
| T5 | Flooder | Triggers many diversions to exhaust the lawyer or decoys |
| T6 | Neighbour | Shares an IP address with innocent users |
| T7 | Framer | Tries to get an innocent user diverted or locked |
| T8 | Account thief | Has a valid password, sometimes a stolen device session, never the second factor |

**Assumed:** attackers know the design but not keys, current placement or live thresholds.

**Out of scope:** volumetric DDoS, insiders with cluster access, kernel or container-runtime zero-days, attacks on the CI provider.

**The funnel is in scope.** It terminates every session, which makes it the most valuable target.

## 4. Breach, defined

v4 never said what a breach is. These events, and nothing else, count:

| ID | Event | Source | Response |
|---|---|---|---|
| B1 | Suspicion score crosses the divert threshold | Scorer | Divert the session, start the lawyer |
| B2 | Any packet to a tripwire address | Tier B decoy | Lock that source's session, no bail |
| B3 | Honeytoken from a decoy is used anywhere | Gateway | Lock that session, no bail |
| B4 | Unexpected process, shell, file write or outbound connection in a workload pod | Falco | Isolate the pod, rotate the app |
| B5 | A component misses its heartbeat | Operator | Fail over, investigate |

B1 is suspicion. B2 to B4 are treated as confirmed. Only B1 sessions can get bail. Honeytokens are tied to the session they were given to, and a cross-site request is not proof. A LOCKED session has a recovery route that needs strong identity (password and second factor), which starts a new session under raised suspicion. Report how often B2 to B4 fire on innocent traffic; do not assume zero.

## 5. Components

v4 parts are all kept, with honest jobs.

| Component | Job here | Change from v4 |
|---|---|---|
| Funnel (active, passive) | L7 reverse proxy, holds session state | Real sync, real promotion, epoch number to prevent two actives |
| Border guard and scorer | Produces signals and a score | Two stages: before login, after login |
| Clone gateway | Applies pass, divert or lock per request | Diverts at request level, so no TCP hand-off is needed |
| Watchdog and ledger | Append-only event log | One log replaces the four copies |
| Decoy Tier A | Believable responses, synthetic data only | New. This is where bail applies |
| Decoy Tier B | Silent tripwire on addresses no client is ever given | v4's sandbox. No bail |
| Lawyer | Decides release (section 7) | Rewritten |
| Operator | Watches and notifies, never decides | Built, one per layer |
| Commander | Handles events, wave and rotation | Hard cap checked before any spin |
| Spinner | Deploys from a fixed, tested config library | SPIN and REST only |
| App rotator | Moves app pods, service addresses and ports | New. This moves what attackers map |
| Investigator | Reads the log, returns breach, crash or inconclusive | Read-only, with a time budget |
| Central (minimal) | Issues commander tokens, records confirmed techniques | New rules need human review. No automatic config generation |

**If Central is down:** keep serving with the last approved rules and stop accepting changes. v4's "Central down means system down" would give attackers an off switch.

## 6. Session lifecycle

A session is identified by a signed cookie. Before a cookie exists, use source address plus client fingerprint, and never divert a whole address because of one client (T6, T7).

Suspicion survives cookie deletion: after a diversion, the account and the address plus fingerprint start with a higher score for a limited time. This raises the score, it does not block. Releases are limited per account and per address plus fingerprint, so a new session does not reset the limit.

```
NEW -> PASSED -> DIVERTED -> PROBATION -> CLEARED
                    |            |
                    |            +-> DIVERTED (once; the second time is DENIED)
                    +-> DENIED (expires)
PASSED, DIVERTED or PROBATION -> LOCKED on B2 or B3
```

| Transition | Rule |
|---|---|
| PASSED to DIVERTED | B1 |
| DIVERTED to PROBATION | Lawyer approves |
| DIVERTED to DENIED | Lawyer denies, or the ceiling passes without enough evidence |
| PROBATION to CLEARED | N clean requests over T seconds, then stop extra limits |
| DENIED to NEW | Expires after a set time. No permanent bans, and offer a visible recovery route |

**Safe release rules**

1. Issue a new session token on release. Cookies and tokens seen by the decoy stop working.
2. No decoy data ever reaches production.
3. Probation is limited: lower rate, and sensitive actions need a fresh login.
4. Release can be revoked at any time.
5. Internal and control calls are authenticated. No debug pages on public ports.
6. A cleared session keeps some raised suspicion for a limited time.

The values of N, T, the DENIED expiry and journal retention are set at G4 from tuning data.

**Logins and writes made inside the decoy**

- The decoy never receives a real password. The gateway sends logins to the real auth service, and the decoy gets only yes or no. The same per-account login limits apply there, because the answer confirms a password.
- State-changing requests are held in a journal, not executed. The user sees "processing", never a false success.
- On release, replay only allowlisted, idempotent requests through the normal checks. Each journaled request carries the version of the record it was based on, and replay is refused if that has changed. Probation rules apply to replay, including fresh login for sensitive actions. For everything else, ask the user to resubmit.
- On denial, discard the journal after the retention period.

## 7. The lawyer

If the lawyer only re-reads the scorer's signals, it is just a second threshold. It must earn its place with evidence the scorer did not have:

| Evidence | Points towards release | Points towards denial |
|---|---|---|
| Behaviour in the decoy | Continues the same task, follows visible links | Probes, sends payloads, enumerates |
| Bait contact | None | Touches a hidden link or honeytoken |
| Identity after login | Valid login, known device | Many accounts, repeated failures |
| Step-up check | Passes a fresh login or one-time code | Fails or ignores it |
| Cause of diversion | No credit, recorded only, because the client can choose it | Not used |

**Decision method.** Add up log-likelihood ratios as evidence arrives and stop at either bound (Wald's sequential test):

```
L = sum of log( P(evidence | benign) / P(evidence | attacker) )
release if L >= log((1 - beta) / alpha)
deny    if L <= log(beta / (1 - alpha))
otherwise keep watching until the ceiling
```

`alpha` is the target rate of releasing attackers, `beta` the target rate of denying innocents. Those guarantees assume independent evidence and correct probabilities, and neither will hold exactly. So measure the real error rates and never quote alpha as the result.

**Rules**

- Likelihoods come from tuning data only.
- Related evidence is grouped and counted once, because following links, avoiding bait and staying on task are nearly one signal.
- The absence of a bad sign is weak evidence.
- Ceiling: 15 s by default, tested at 5, 15 and 30 s. At the ceiling, offer a step-up check once, then deny. The clock pauses during the step-up, which has its own limit.
- Good behaviour alone must not be enough for release, or T4 wins. Cap the evidence it can add, and require one item the attacker cannot cheaply fake.
- Bounded queue. When full, sessions stay diverted and get the step-up offer. Never release because of load.
- Every decision logs its evidence and reasons.

## 8. Rotation

- Move service addresses, ports and app pods on a timer with random jitter, and again after B4.
- Drain before stopping: old pods finish current requests.
- The wave cap is checked before every spin. At the cap, reuse a warm instance or do nothing.
- Existing long connections stay on the old backend until drained. Measure how many break.

## 9. Experiments

Fix this section before any results exist. Any later change goes in `DEVIATIONS.md` with a reason.

**Arms**

| Arm | Setup |
|---|---|
| E0 | No defence |
| E1 | Block at the threshold, no decoy |
| E2 | Divert, no release |
| E3 | Divert, release after a fixed timeout (described by Falahiazar et al. 2014) |
| E4 | Divert, second threshold on the scorer's own signals (two thresholds: Liu et al. 2000) |
| E5 | Divert, step-up check only, offered immediately |
| E6 | Divert, full lawyer |
| E7 | E6 plus rotation |

E3 to E5 are the simple alternatives. **If E6 does not beat them, that is the finding, and we report it.** Then remove one evidence type at a time from E6.

**Traffic**

- Normal users with varied tasks.
- Awkward but innocent users: VPN, shared address, broken links, API clients, password managers, night-shift workers, screen readers, slow networks.
- Attackers T1 to T8, plus an attacker that searches for the best way to be released.
- Tuning and test sets use different generators, tasks and seeds. Test data is opened once.

**Metrics**

| Metric | Definition |
|---|---|
| Wrongful diversion | Innocent sessions diverted / innocent sessions |
| Innocent recovery | Diverted innocents released / diverted innocents |
| Innocent interruption | Diverted innocents shown a step-up / diverted innocents |
| Time stuck | Time in the decoy over a fixed period, unreleased sessions count the full period |
| Time to release | Diversion to first production response (median, p95) |
| Wrongful release | Diverted attackers released / diverted attackers, by attacker type, per session and per attacker over all tries |
| Decoy escape | Diverted attackers who reach production without a release |
| Harm after release | Attacker goals reached in production after release, during probation and after CLEARED. A confirmed password counts as a goal |
| Attacker success | Attacker goals reached in production, overall |
| Broken sessions | Sessions cut by rotation / active sessions |
| Added latency | p50 and p95 compared with E0 |

**Hypotheses (proposed targets, to approve)**

- H1: E6 cuts innocent time stuck, over a fixed period, by at least half compared with E2. Also report it against E3 and E5, which are the harder comparisons.
- H2: wrongful release in E6 is at most 2%, using the upper 95% bound, for T4 and for T8 separately. Never pool attacker types.
- H3: at the same wrongful release rate, E6 recovers more innocents than E3, E4 and E5. The main comparison is E6 against E5, with innocent interruption reported beside it.
- H4: rotation breaks at most 1% of active sessions.

**Sample size**

- At least 30 seeds per arm, with the same seeds across arms so comparisons are paired.
- H2 needs volume and independent sessions. Generate each T4 and T8 session independently, with its own seed. Use an exact binomial bound, fix n in advance, at least 300 diverted sessions for each type. Zero releases in 300 gives an upper bound of 1.0%, one gives 1.6%, two give 2.1% and fail.
- For other metrics, sessions within a seed are not independent. Bootstrap by seed. Never bootstrap a zero count.
- Correct for multiple comparisons in H3.

**Two test beds, reported separately**

1. Simulation: real decision code, simulated clock. Many seeds. Gives decision quality only.
2. Cluster: real processes and network on kind. Fewer seeds. The only source for latency, rotation and time-to-release figures.

## 10. Limits to state in the paper

- Users and attackers are scripted by the same team that built the defence. Results cover only the attackers tested.
- One small app, not production traffic.
- Likelihoods will not transfer to other apps without new tuning.
- Shared CI machines make latency noisy. Report the spread.
- Falco has known bypasses, so B4 can miss things.
- Diverting real users to decoys raises consent and privacy questions. Any real trial needs review.

## 11. Repo and environment

```
src/{common,funnel,scorer,gateway,decoy,lawyer,operator,commander,spinner,rotator,investigator,central}/
app/          demo app being protected
traffic/      users/ and attackers/
sim/          simulated-clock test bed
deploy/       kind config, manifests, Cilium policies, Falco rules
experiments/  configs, seeds, raw results, analysis
paper/        IEEE draft
docs/         v4, literature review, EXPLAIN.md
legacy/       June PoC, unchanged
```

- Python 3.12, asyncio, typed event schemas shared by every component.
- No Docker or Kubernetes on Umesh's PC (low RAM). Core and simulation run as plain processes. Cluster work runs in GitHub Actions.
- Attack traffic only ever targets containers this repo starts, on an isolated network.
- Raw results are kept. Every table and figure is generated by a script from raw results.

## 12. Build order and gates

If a gate still fails after three serious attempts, write down why, skip only what depends on it, and continue. Finish G1 to G4 before starting G5.

| Gate | Work | Passes when |
|---|---|---|
| G0 | Read the closest papers in full. Search for prior work on releasing wrongly diverted users | No paper already solves it, or the claim is narrowed |
| G1 | Schemas, demo app, funnel, gateway, real signals | A scan is diverted with no special header; a normal user is not |
| G2 | Decoys, journal, login broker | Diversion gives no obvious error; no real password or data in the decoy |
| G3 | Lawyer, release, probation | An innocent diverted session returns to production end to end |
| G4 | Traffic, simulation, tuning | Test set untouched; parameters frozen and tagged in git |
| G5 | Operator, commander, spinner, rotator, investigator, central | Failover and capped rotation pass tests |
| G6 | Cluster on GitHub Actions | One scripted attack and one innocent recovery pass with real components |
| G7 | Run the experiments | Raw data committed, analysis reproducible with one command |
| G8 | Attack the lawyer (T4, T5, T7, T8, searching attacker) | Results reported, good or bad |
| G9 | Paper draft and EXPLAIN.md | Every number traces to a results file |

G1 to G4 already make a publishable core. If usage runs out, stop there cleanly before starting G5.

## 13. Decisions for Umesh

Approved on 26 Dec 2026 with the defaults below.

| # | Decision | Default |
|---|---|---|
| D1 | Targets in H1 to H4 | As written |
| D2 | Bail ceiling | 15 s, tested at 5 and 30 |
| D3 | Repo visibility | Private until submission |
| D4 | Falco or Tetragon | Falco |
| D5 | Your idea of a small model per instance, supervised by a large one | Later experiment, off by default. Adding it now would blur what the lawyer contributes |
| D6 | Security reviewer | Ask your senior to review sections 3, 4 and 7 before submission |
