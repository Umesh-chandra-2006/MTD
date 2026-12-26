# G0 report

Date: 2026-12-26 (UTC). Replaces the earlier partial version. SPEC.md has not been edited.

**Update, 26 Dec 2026, later the same day.** The 1998 paper has now been read in full (11 pages, from the author's
Penn State page, `s2.ist.psu.edu/paper/acsac98.ps`). It gives no rule for deciding innocence and has no experiments,
so the proposed claim still stands. The 2006 DAIS article is still unread: no free copy was found. The claim stays
provisional.

## 1. The answer

**The idea is not new. The test of it may be.**

Isolating a suspicious user, continuing to watch them, and returning them with their work if they
are innocent was published by Jajodia, Liu and McCollum in 1998 and extended by Liu, Jajodia and
McCollum in 2000. They are the origin of isolate-and-merge and we must say so.

| Part of our plan | Already done? |
|---|---|
| Isolate a suspect without telling them | Yes, 1998 and 2000 |
| Return innocent users and keep their work | Yes, 1998 and 2000, more completely than our design |
| Keep collecting evidence during isolation | Yes, as an idea: 2000, and DAIS 2001 |
| Two thresholds, suspicious and malicious | Yes, 2000 |
| Release when a time limit passes (our arm E3) | Yes, described in Falahiazar et al. 2014 |
| Measures for false suspicion and lost innocent work | Yes, defined in AITDB 2002 |
| A stated rule for *releasing*, with measured error rates | Not found |
| Comparing ways of releasing | Not found |
| An attacker who tries to get released | Not found |

So **no new mechanism is left to claim**. What is left is an experiment on the release decision.
That is a narrower, empirical contribution. It is only worth publishing if the comparison is fair
and the attacker is strong, and section 6 shows that the current experiment plan is not there yet.

**One paper could still shrink this further.** I could not open the 2006 journal version of DAIS.
A search summary says it measures the effect of isolation on good and suspicious users. Read it
before publishing any novelty claim (section 9).

### Proposed claim

> Isolating suspicious users and merging innocent ones back is due to Jajodia, Liu and McCollum
> (1998, 2000). Their work takes the finding of innocence as an input. We study that finding. For
> web sessions diverted to a decoy, we define a release rule that uses evidence gathered after
> diversion, and measure how many innocent users it recovers, how fast, and how many attackers it
> wrongly releases, including attackers who know the rule and try to be released. We compare it
> with never releasing, releasing after a timeout, a second threshold, and a step-up check alone.

Do not write "first". If wanted, write "we found no earlier measurement of this", with the search
limits from section 9. Do not claim the lawyer *beats* the alternatives until the data says so.

## 2. The 2000 paper compared with our lawyer

Liu, Jajodia, McCollum, "Intrusion Confinement by Isolation in Information Systems", *Journal of
Computer Security* 8(4), 2000. Read in full, all 38 pages, as page images. Page numbers are those
of the supplied copy.

### 2.1 How does it isolate users and merge innocent ones back?

- Production data is the "main" version. Each suspicious user gets private versions of only the
  items they change (p. 14).
- **One-way isolation:** the suspect reads live production data plus their own changes. Trusted
  users never see the suspect's changes (p. 12, 16, 17).
- **If malicious**, the private versions are deleted (p. 15).
- **If innocent**, they are merged. The system builds a graph of which transactions must come
  before which. A cycle means a conflict, and some transactions are undone until no cycle is left
  (p. 17 to 19). It can do this at release time or continuously (p. 19 to 21).
- It also handles several isolated users at once, and file systems (p. 21 to 32).

The paper argues against our kind of decoy. It calls a separate lookalike system "fishbowling" and
says it wastes resources, cuts an innocent user off from the real system, and "makes no provision
for re-merging updates" (p. 3, 4). **Our Tier A decoy is a fishbowl with a journal added.** We
need to answer that criticism. Our reason is that one-way isolation lets a suspect read live
production data, which is unacceptable when stealing data is the threat.

### 2.2 Who decides that someone is innocent, how fast, and on what evidence?

| | 2000 paper | Our lawyer (SPEC.md section 7) |
|---|---|---|
| Who | The intrusion detector or a human security officer | An automatic evaluator |
| Evidence | No attack signature matches; or the officer has "non-technical evidence", such as questioning the user; or "some statistics of gradual anomaly" (p. 11) | Behaviour in the decoy, bait, login, step-up check, cause of diversion |
| Rule | None given. A threshold is defined for becoming suspicious, not for becoming innocent | Sequential test with two bounds |
| Speed | No time or limit given. Merging is called "almost no delay" in continuous mode (p. 20), but that is the merge, not the decision | 15 s ceiling, then a step-up check |
| Error rates | Defined for detection, not release. It warns that an isolated intrusion may never be detected (p. 7) | To be measured |

This is the real gap between the two.

### 2.3 Is that decision tested, including against attackers seeking release?

**No.** The paper has no experiments. It has proofs and invented worked examples, such as a
detection rate of 0.20 rising to an isolation rate of 0.94 (p. 7; I recomputed both). "Evaluate
the feasibility" means presenting two protocols. An attacker who behaves well in order to be
released is not discussed.

It does raise our attacker T7: someone "intentionally spoofing" a user to provoke a response
against them (p. 3). Cite it for that.

### 2.4 How does its merging compare with our journal and replay?

| | 2000 paper | SPEC.md section 6 |
|---|---|---|
| Suspect's writes | Executed on private versions | Held, not executed |
| Suspect sees own changes | Yes | No, only "processing" |
| Later steps can build on earlier ones | Yes | No, the next step has nothing to build on |
| What returns | Everything that does not conflict | Only allowlisted idempotent requests; the user redoes the rest |
| Conflict detection | Yes, with a correctness proof | None specified |
| Trusted work undone | Possible | Never |
| If the release was wrong | The attacker's changes enter production as a batch | Each request faces normal checks again |
| Suspect reads live production data | Yes | No |

**Theirs preserves more work. Ours is safer when the release decision is wrong, and simpler.** We
must not present ours as better at merging. Two gaps in ours should be fixed:

1. **Stale requests.** "Idempotent" does not mean safe. "Set address to X" can be repeated, but may
   overwrite a newer change. Attach the record's version to each journaled request and refuse
   replay if it has changed. This is a small form of their conflict check.
2. **Replay as a weapon.** The journal can carry an attacker's writes into production at the moment
   of release. Replay must obey the probation rules, including fresh login for sensitive actions.

## 3. The papers around it

| Work | Read? | What it adds | Release decision tested? |
|---|---|---|---|
| Jajodia, Liu, McCollum, ACSAC 1998 | Full | The origin: isolation for database users, merging, less loss for incidents "later deemed innocent". It assumes complete isolation (p. 4). It already argues against fishbowling (p. 2) and mentions someone "intentionally spoofing" a user (p. 2). Its "suspicion factor", from 0 to 1, chooses whose work to undo in a conflict (p. 7), not whom to release | **No.** The detector or an administrator decides, no rule is given, and there are no experiments, only three imagined applications (p. 10) |
| Fayad, Jajodia, McCollum, ACSAC 1999 | Full | Sorts data by sensitivity and blocks suspects from critical items. The detector decides innocence; an administrator resolves conflicts | No experiments |
| DAIS, Liu, 2001 design paper | Full | An Oracle design. The detector "tells" the system a user is innocent. Trusted work is never undone. Notes that longer observation, "collecting and investigating more proofs", improves accuracy | No. Says its own security "is not addressed" and that attacks could let malicious users "stay at large" |
| DAIS, Liu, Wang, Li, *JNCA* 29(4), 2006 | **Not opened** | Journal version | **Unknown; must be checked** |
| AITDB, Luenam and Liu, 2002 | Full | Adjusts both thresholds. Defines a false alarm rate (suspects later found innocent), innocent work undone, and average isolation time | No. Evaluation is listed as future work |
| ITDB, Liu et al., 2004 | Detection, isolation, tuning and evaluation parts | A working prototype. Example rule: if over 50% of isolated users are innocent and undo cost is high, raise the threshold | **No.** Its tests "assume that ... no user is isolated" and "the Intrusion Detector is not evaluated" |
| ITDB user manual | Full | A scripted demo: a user is isolated, then merged after "the final innocent transaction" | A demo, not a test |
| SQRM, Dai et al., 2011 | Nearly all (not the end of the references) | Blocks trusted users from data a suspect has changed | No. It assumes "detection of suspicious users is accurate and prompt" |
| Falahiazar et al., 2014 | Full text, not figures | Describes a **time limit on isolation**: if innocence or guilt is unproven, the user is declared innocent. If guilt appears later, damage control starts | No. It measures threshold tuning with four clients, one malicious, not release accuracy |
| Alcatraz, Liang et al., ACSAC 2003 | Most of it | The same idea for untrusted programs. A person reviews the changes, then commits or discards | Not about users |
| Mattsson, 2004 | Full | Blocks access on detection; no isolate-and-release | Not applicable |

Two lessons for us:

- **Timeout release is published**, with innocence as the default. Our arm E3 must cite it. It also
  gives T4 an easy win: wait. That makes E3 a useful baseline.
- The demo's rule, release after a final innocent action, is exactly what a bail seeker exploits.

## 4. The five arXiv papers

Read as extracted text from the PDFs in arXiv's public Google Cloud bucket, latest version
found there. Figures were not inspected visually. For 2512.07827 I did not read the last
part of the appendix feature table.

### 2611.07611v1, "A Gingerbread House for LLM Agents" (5 Nov 2026): closest work
- A router keeps a per-client state (normal, suspect, confirmed) and sends every request
  after confirmation to an isolated shadow copy.
- Real compromise, no defence vs static plan: Opus 4.8 26/40 to 5/40; ARTEX 20/40 to 0/40
  (31 valid runs); ARTEX on 20 new tasks 15/20 to 0/20.
- **No release:** "A misclassified user would stay on the shadow, because the router never
  moves a client back." It also advises operators to "keep a way to release a client".
  This supports the motivation, and it also makes release an obvious next step for others.
- False positives were barely tested. A same-origin link crawler was never confirmed in 117
  runs, and became suspect in 2. The authors say it does not represent logins, searches,
  uploads, API clients or interleaved traffic.
- Client identity is the "most exposed assumption": state was per listener, so an attacker
  who changes identity would start over.
- There is no blocking or detection-only baseline.
- Code and data were not public when it was written.

### 2402.09191v2, "Cyber Deception Reactive: TCP Stealth Redirection" (Feb 2024)
- Snort alerts make an SDN controller move a live TCP connection to an on-demand clone.
- **Claims a return path:** the controller "could seamlessly return the connection to the
  original server if Snort re-issued an alert".
- No experiment measures that return. The paper gives no rule for deciding innocence, does
  not discuss state written on the clone, and does not consider an attacker seeking release.
- The experiments trigger redirection at packet 100, not on real attack detection.

### 2512.07827v1, ADLAH (Dec 2025)
- An RL agent chooses `wait` or `deploy` to escalate a source IP to a honeypot. There is no
  release action; redirect rules expire on a TTL and idle pods end after 20 minutes.
- **No quantitative results.** The authors say no high-interaction sessions were recorded
  because forwarding did not work. Do not cite it as evidence that adaptive diversion works.
- It is a honeynet, not a production application with real users mixed in.

### 2504.02431v2, Koney (Apr 2025)
- A Kubernetes operator that deploys traps from policy documents. It can redirect a matching
  request to a honeypot, but does not divert a client's whole session or release anyone.
- It names stateful, conditional policies as something its design lacks.
- No quantitative performance evaluation.

### 2601.13515v1, HPA and Random Forest (Jan 2026)
- Writes attacking IPs into an Nginx config so their traffic goes to honeypot pods.
- Describes no release. "Lifting the attack status" there restores the autoscaler limit; it
  does not return an IP.
- Weak evidence: synthetic traffic; 404/403 responses are labelled as attacks; IP is the
  feature; the client IP comes from `X-Forwarded-For`. The authors note possible overfitting.
- If identity comes from an untrusted `X-Forwarded-For`, an attacker can get someone else
  diverted. Our design must not repeat this.

### Other decoy work

I searched these for release, false positives and state handling, and read the matching passages
only.

- **Shadow Honeypots** (USENIX Security 2005): judges single requests, shares state with
  production, and rolls back attacks. Misclassified requests are served correctly.
- **SunDEW** (2020): suggests a forced password change as a remedy for false positives. Its
  prototype follows attackers by cookie, so deleting the cookie escapes the decoy.
- **Honey-patching** (Araujo et al., draft chapter): no return path found.
- **AgentSnare** (2607.26998), **AgentTrap** (2610.02869), **Rouxii** (2609.26555), **Honeyquest
  for LLMs** (2606.21037), **Optional Traps** (2611.19295): keyword-checked, no release found.
  Rouxii builds attackers that detect honeypots, which makes T4 realistic.

## 5. SPEC.md section 2, re-run

I ran the PoC services from a scratch copy, on loopback only. Small stand-ins replaced the missing
operator, spinner and backend. **All eleven findings hold.** Nothing was wrong, but five need more
detail.

| # | Result of the re-run | Change to the text |
|---|---|---|
| A1 | 50 rapid bad paths: 0 diverted, score 0.075 | Add: every client without the header gets this same fixed score |
| A2 | `/verdict` returned 404 `not_found` after a real diversion | None |
| A3 | History field missing. With history 0: 0 of 179,499 approved | None |
| A4 | Seed 1 gave the spec's exact counts: 9,623 of 179,499 (5.36%). Seeds 2 and 3: 5.41%, 5.34% | Add: with 5 to 9 prior sessions it is about 4.2%. Almost every approval contains a weak "hard" signal, since soft signals alone need all five at maximum |
| A5 | Score 0.255, not diverted | None |
| A6 | `/release` returned 404 | None |
| A7 | `/sync` 200, then `/sessions` returned `{}` | None |
| A8 | Attacker 503, normal request 200 | Add: tested without a cluster. The manifests agree: the pod only sleeps and has no Service |
| A9 | Confirmed from the file listing | Add: the README also names spinner and commander Dockerfiles that do not exist |
| A10 | Confirmed from the source | None |
| A11 | **Now run, not just read:** 10 diversions caused 10 SPIN commands with the cap at 3 | Change the evidence to "ran it" |

**Three new findings to add:**

| # | Finding | Evidence |
|---|---|---|
| A12 | Anyone who can reach the lawyer can write their own verdict | Posting invented numbers to `/divert` returned APPROVED |
| A13 | Any client can read every session's score | `/_mtd/sessions` on the public port returned 200 |
| A14 | Anyone who can reach the funnel's control port can redirect all traffic | Posting to `/backend` with no credentials returned 200 |

The new build needs authenticated internal calls and no debug pages on public ports.

## 6. Weakest assumptions in the spec

Most serious first.

1. **The lawyer may be unable to beat a step-up check (E6 against E5).** Section 7 says good
   behaviour is not enough and requires "one item the attacker cannot cheaply fake". In practice
   that is a login or one-time code, which is what E5 already uses. So E6 may only add delay.
   H3 could fail by design. The lawyer can still win in two ways: fewer innocent users interrupted,
   or fewer releases of attackers holding stolen passwords. **The spec measures neither.**
2. **The attacker who matters most is missing.** T1 to T7 have no one with a stolen password or
   stolen device session. That person passes "valid login, known device" and perhaps the step-up.
3. **H2 can pass while the lawyer fails.** It pools all attackers. If T4 were released 10% of the
   time and six easy types never, the pooled rate would be 1.4%, under the 2% target.
4. **The H2 statistics do not work as written.** Zero releases in 300 gives an upper bound of 1.0%,
   and one gives 1.6%, but two already give 2.1% and fail. Those figures assume independent
   sessions, which section 9 says they are not. A bootstrap by seed cannot fix this: with zero
   releases it returns zero. Counting whole seeds, 30 clean seeds only show a rate below about 10%.
5. **H1 is too easy.** E2 never releases anyone, so its "time stuck" depends only on when we stop
   the clock. Almost any release rule passes.
6. **The decoy disturbs the evidence.** It holds synthetic data, so a real user sees the wrong
   account, gets confused, and retries or explores. That looks like an attacker. The 2000 design
   avoids this by showing real data.
7. **15 seconds is short.** A person may make only a few requests in that time, and may need longer
   to fetch a code. The spec does not say if the clock stops while they do.
8. **Evidence is not independent.** Following links, avoiding bait and staying on task are nearly
   the same signal. Adding them as separate items makes the lawyer overconfident.
9. **We write both sides of the test.** Measured release rates describe our scripts, not attackers
   in general. This cannot be removed, only stated and reduced with an attacker that searches for
   weaknesses.
10. **Some values are undefined:** N and T for probation, expiry of DENIED, and journal retention.

## 7. How an attacker could abuse the lawyer

| # | Attack | Why the spec allows it | Fix |
|---|---|---|---|
| L1 | **Delete the cookie.** The client becomes NEW and leaves the decoy without meeting the lawyer | Sessions are identified by cookie, and section 6 refuses to divert a whole address | Carry suspicion on account and on address plus fingerprint, for a limited time, as a *higher starting score*, not a block. Measure escapes |
| L2 | **Keep trying.** At a 2% error per try, 10 tries succeed 18% of the time and 35 tries about 51% | The "once" limit is per session. New sessions reset it, and DENIED expires to NEW | Limit releases per account and per source group. Report success per attacker, not only per session |
| L3 | **Act normal** (T4) | Behaviour counts towards release | Keep the cap. Treat a missing bad sign as weak evidence |
| L4 | **Supply a good excuse.** Use a VPN or shared address on purpose | "Cause explained: VPN" counts towards release | Give no release credit for anything the client chooses. Record it only |
| L5 | **Use a stolen account** | Valid login and known device count strongly | Add attacker T8. Prefer a fresh second factor over history |
| L6 | **Test passwords from inside the decoy.** Real logins still get a real yes or no | Section 6 passes the real result into the decoy | Apply the same per-account limits there. Count a confirmed password as an attacker goal |
| L7 | **Frame someone** (T7). Trick their browser into loading a honeytoken link, and they are locked with no bail | B3 locks any session that uses one. B2 locks by source, which may be shared | Tie tokens to the session they were given to. Ignore cross-site requests as proof. Give LOCKED a recovery route that needs strong identity |
| L8 | **Learn from the signals.** "Processing", the step-up prompt and a new token reveal diversion and release | They are visible by design | Assume the attacker knows. Use the same wording and step-up in production |
| L9 | **Flood the queue** (T5) so innocent users stay stuck | A full queue keeps sessions diverted, which is the right choice, but costs innocents | Quotas per source group. Report innocent recovery during a flood |
| L10 | **Load the journal**, then get released | Replay runs at release | See section 2.4 |
| L11 | **Wait out probation**, then attack | CLEARED after N clean requests | Keep a raised score after clearing. Measure harm after CLEARED too |

L1 and L2 matter most, because they beat the system even if the lawyer decides perfectly.

## 8. Proposed changes to SPEC.md

Nothing below is applied yet.

| # | Section | Change |
|---|---|---|
| P1 | 1 | Replace the claim with section 1 of this report. Remove "no direct match for the lawyer". Credit the 1998 and 2000 papers as the origin |
| P2 | 1, 9 | Credit timeout release to Falahiazar et al. 2014, two thresholds to the 2000 paper, and the measures to AITDB |
| P3 | 2 | Apply the clarifications and add A12 to A14 |
| P4 | 3 | Add **T8, account thief**: has a valid password, sometimes a stolen device session, never the second factor. Give T4 full knowledge of the rule and repeated tries |
| P5 | 4 | Session-bound honeytokens, and a recovery route for LOCKED |
| P6 | 6 | Suspicion that survives cookie deletion, and limits on repeated release |
| P7 | 6 | Version check on replay; probation rules apply to replay; authenticated internal calls |
| P8 | 7 | No credit for client-chosen causes. Group related evidence. Pause the clock during step-up, with its own limit |
| P9 | 9 | H1: compare time stuck over a fixed period with **E3 and E5**, not only E2 |
| P10 | 9 | H2: must hold for **T4 and T8 separately**. Generate attack sessions independently, use an exact bound, set the count in advance, and also report per attacker |
| P11 | 9 | H3: main comparison is E6 against E5. Add **share of innocent users interrupted** as a measure |
| P12 | 9 | Offer the step-up immediately in E5, so that it is a fair rival |
| P13 | 9, 10 | Add an attacker that searches for the best way to be released, and state that results cover only the attackers tested |
| P14 | 6, 9 | Give defaults for N, T, DENIED expiry and journal retention at G4, from tuning data |
| P15 | 12 | Match your instruction: after three serious failed attempts, record why, skip only what depends on it, and continue |

**The likely outcome to be ready for:** a plain step-up check may do as well as the lawyer. SPEC.md
already says we would report that. It would still answer the question, but as a smaller paper.

## 9. What I need from you

1. **Reply "approved"** to accept P1 to P15 and the defaults in SPEC.md section 13, or list what to
   change.
2. **The repository is public.** CLAUDE.md and decision D3 say private. I have not changed it.
   You can do so in GitHub under Settings, General, Danger Zone. Its contents may already have
   been seen or copied.
3. **Two papers, if your library has them:**
   - **Most important:** Liu, Wang, Li, "Real-time data attack isolation for commercial database
     applications", *JNCA* 29(4), 294 to 320, 2006, doi:10.1016/j.jnca.2005.03.001.
   - Jajodia, Liu, McCollum, ACSAC 1998, pages 73 to 82. **Done, read in full.**

   The novelty wording in the paper cannot be final without the 2006 article.

**Limits of this review.** I used web searches, not a citation database, so I have not seen a full
list of papers citing the 1998 and 2000 work. Also unread: Falahiazar and Rohani 2010 and
Falahiazar et al. 2012, cited by the 2014 paper for the time limit, and Luenam et al.'s 2008 book.
"Not found" does not mean "does not exist".

## 10. In simple words

Think of a shop that quietly moves a suspicious customer into a copy of the shop.

- Researchers described this in 1998 and 2000, including how to bring an innocent customer back
  with their basket.
- They did not say how to decide who is innocent. They assumed a guard would know.
- Our work is about that decision. How often do we free the honest customer, how long do they wait,
  and how often does a thief talk their way out?
- The simple rival is "show me your ID". If that works just as well, we do not need a lawyer, and
  we should say so.
