# G0 report (PARTIAL: gate not passed)

Date: 2026-12-26 (UTC).

**G0 cannot be completed yet.** `CLAUDE.md`, `SPEC.md`, `docs/` and `legacy/` are not in
this repository. `main` has one commit (`18d1fa6`) containing only `README.md`; there are
no other branches with content.

| G0 task | Status |
|---|---|
| Read the five arXiv papers in full | Done |
| Search for prior work on releasing wrongly diverted users | Done; the 2000 isolation journal paper itself was not found (section 3) |
| Re-run the checks in SPEC.md section 2 | **Not done**: no SPEC.md |
| List the spec's weakest assumptions | **Not done**: no SPEC.md |
| Ways to abuse the lawyer | Provisional questions only (section 5) |
| Proposed spec changes | Provisional only (section 6) |

The claim tested here is inferred from the task text, not from the spec: *a mechanism that
releases users who were wrongly diverted to a decoy.*

## 1. Is the claim still new?

**Not in its broad form.** Releasing a wrongly diverted user, and even merging their work back,
has been published since about 2000. Do not claim to be first at either. Earlier work:

- **DAIS** (Liu, 2001), implementing Liu, Jajodia and McCollum (2000): suspicious database
  users work on isolated versions. If "proved innocent", their updates are merged back, with
  conflict detection and resolution. This is a full design for release *and* reconciliation.
- **Shadow Honeypots** (2005): misclassified legitimate requests are handled correctly and
  "transparently to the end user"; state changes from attacks are rolled back.
- **SunDEW** (2020): offers locking the account and forcing a password change as
  "a remediation for the possible false positives" sent to the clone.
- **2402.09191** (2024): says the controller could return a false-positive connection.

**A narrower claim may still be open: the release decision itself.** In what I read:

- DAIS takes innocence as an input. Its Intrusion Detector "tells" the system that a user is
  innocent. DAIS gives no release rule or error bound, says that its own security "is not
  addressed in the prototype design", and notes that attacks on it could let malicious users
  stay at large.
- Shadow Honeypots judges single requests by detecting memory violations and shares state with
  production. It does not judge a client's behaviour over time in an isolated copy.
- SunDEW and 2402.09191 describe release but do not evaluate it.
- 2611.07611 has no release at all.

I found no work that specifies a release rule, bounds wrongful release, and tests it against
an attacker who is trying to be released. A search cannot prove absence.

Candidate wording, to check against the spec: *an evaluated release decision for clients
diverted to a shadow application, with a stated wrongful-release bound, tested against an
attacker who knows the release rule.*

## 2. The five papers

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

## 3. Other prior work

Opened and searched for release, false positives and state handling. I read the matching
passages, **not the full papers**. "DAIS" quotes come from the design PDF on the authors' site.

| Work | Release? | Decision rule | State |
|---|---|---|---|
| DAIS (Liu, 2001) | Yes | External detector declares innocence | Merged; conflicting work backed out |
| Shadow Honeypots (USENIX Security 2005) | Per request | Shadow sees no memory violation | Shared; rolled back on attack; remote back-end changes not handled |
| SunDEW (2020) | Suggested only | Password change by the real user | Clone uses a separate database |
| Honey-patching (Araujo et al., draft chapter) | No return path found | Not applicable | Session forked, secrets redacted |

Other points that affect our design:
- SunDEW's prototype tracked diverted attackers by session cookie. An attacker who modified or
  deleted the cookie could escape the clone.
- SunDEW warns that one account may have a real user and an attacker active in parallel, so the
  account alone is a poor unit for diversion or release.
- DAIS may discard some of an innocent user's work when it conflicts with production.

**Still unread:** Liu, Jajodia and McCollum, *Journal of Computer Security* 8(4), 2000. It is
the source of the DAIS algorithm and includes a probabilistic analysis. **Read it before any
novelty claim is published**, because it may contain a decision threshold.

**Keyword-checked, not read in full:** AgentSnare (2607.26998v5), AgentTrap (2610.02869v1),
Rouxii (2609.26555v1), Honeyquest for LLMs (2606.21037v3), Optional Traps (2611.19295v1). The
matches showed no release mechanism. Rouxii matters for another reason: it builds agents that
detect honeypots, and such an agent could behave well once it suspects a decoy.

**Patents:** one search found decoys used to "validate whether the traffic is legitimate or
malicious" (US20230164182A1) but no return-and-merge workflow. This was not a patent review.

## 4. SPEC.md section 2 checks

Not run. The section is not available.

## 5. Questions for the lawyer (provisional)

I assume the "lawyer" is the component that argues for releasing a diverted client. These are
questions to test against the spec, **not findings about it**.

1. **Acting innocent.** Can an attacker get released by browsing normally for long enough?
   Evidence that is cheap to fake should carry little weight.
2. **Release as an oracle.** Does release, or a visible change at release, tell an attacker
   that they were in a decoy and which behaviour clears them?
3. **Retrying.** Can an attacker try many sessions until one is released? A per-decision error
   bound does not hold across unlimited retries.
4. **State laundering.** Are shadow writes copied to production on release? That could deliver
   a stored payload. Are credentials or tokens from the shadow valid afterwards?
5. **Prompt injection.** If an LLM is involved, does it read attacker-controlled text such as
   URLs, headers or form fields?
6. **Identity.** Is the client a session, an account or an IP? Can one user cause another to be
   diverted, or take over a session that is about to be released?
7. **Exhaustion.** Can an attacker flood the review queue so real users wait longer?
8. **Slow poisoning.** If the lawyer learns from outcomes, can an attacker train it?
9. **Hard evidence.** Can the lawyer override a used honeytoken? LLM clients and link
   prefetchers may touch decoys innocently, so "never" and "always" both have a cost.

## 6. Provisional spec changes

To be confirmed once the spec can be read:

1. Replace any "first to release" claim with the narrower one in section 1.
2. Cite DAIS and the 2000 isolation paper, Shadow Honeypots, SunDEW and 2402.09191 as prior
   art, and 2611.07611 as the motivation.
3. Evaluate against an adaptive attacker who knows the release rule.
4. Compare with simple baselines: never release, release after a timeout, step-up
   authentication, and plain blocking.
5. Report wrongful release, time to release for real users, and real compromise after release.
6. Use benign traffic with logins, searches, uploads and API clients, not only a crawler.
7. State what happens to shadow writes. Discarding or replaying them through production
   validation is safer than a direct merge.

## 7. What is needed

1. **Push `CLAUDE.md`, `SPEC.md`, `docs/` and `legacy/`.** Note that this repository is public.
2. If you have library access, the 2000 *Journal of Computer Security* paper above
   (DOI 10.3233/JCS-2000-8402).

G0 can then be finished: section 2 checks, the real spec challenge and final proposed changes.
