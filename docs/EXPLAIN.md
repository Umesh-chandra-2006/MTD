# The system in simple words

Think of the protected website as a shop.

## G1: the front door

- **Funnel** (`src/funnel`): the only door. Every visitor's request passes through it.
- **Scorer** (`src/scorer`): a guard who writes down what visitors do: how fast they go, how many missing pages they
  try, whether they type attack text, how many passwords fail. Each clue adds to a score from 0 to 1. The old demo
  asked visitors "are you an attacker?" and believed the answer. This one only trusts what it sees.
- **Gateway** (`src/gateway`): reads the score. Below the limit, you go to the real shop. Above it, you are quietly
  sent to a copy, called the decoy.

Decisions worth knowing:

- **We follow a signed cookie, not an address.** Many honest people can share one address, for example in an office.
- **Clients that refuse cookies are watched as a group** with the same address and browser type.
- **A request started by another website is refused and not scored.** Otherwise a bad website could make your browser
  misbehave and get you treated as an attacker.
- **Internal calls are signed**, so nobody can talk to the shop or the decoy directly.
- **The demo shop has weak spots on purpose**, so that attackers have something real to win. They only return marker text.

## G2: the copy shop

- **Decoy** (`src/decoy`): looks the same as the real shop but holds made-up customer data. It is told an alias, never
  the visitor's real name, password or address.
- **Login broker** (in the gateway): someone in the copy can still log in. The gateway checks the password with the real
  system and tells the copy nothing. The same limit on wrong guesses applies in both places, because "yes, that
  password is right" is useful to a thief.
- **Journal** (in the gateway): if you change something while in the copy, the change is written on a waiting list and
  not carried out. You see "processing". The real shop uses the same word, so the wording does not give the copy away.
- **Honeytokens**: fake keys planted in the copy. Using one is strong proof of an attack, so that session is locked.
  Each key belongs to one session, so tricking someone else into using it locks the thief, not the victim.
- **Hidden link**: people cannot see it, but programs that collect every link can. The real shop has one too.

What still gives the copy away: a logged-in user sees a made-up address and orders. We cannot avoid this without
showing real data to a suspect. It is a stated limit.

## G3: the lawyer and safe release

- **Lawyer** (`src/lawyer`): works on one question. Should this visitor go back to the real shop? It adds up evidence for
  and against. Enough "for" means release, enough "against" means deny, and otherwise it keeps watching.
- **Good behaviour is capped.** Anyone can act nicely for 15 seconds, so that alone never frees anybody. There must also
  be something hard to fake: a known device, or a one-time code.
- **Step-up check**: if 15 seconds pass without an answer, we ask for the code, once.
- **Probation**: a released visitor gets a new cookie, a speed limit, and must confirm with a code before sensitive
  actions such as sending money. Clean behaviour ends probation.
- **Replay**: held changes are carried out only if repeating them is harmless and nobody changed the record meanwhile.
  For the rest we ask the user to send them again.
- **Limits**: two releases per account per hour, so trying again and again does not pay. If the lawyer is busy or broken,
  nobody is released by accident.

### Hostile review after G3

I attacked my own code and fixed eight problems, each now covered by `tests/test_review_g3.py`: a step-up that carried
over to another account, password guessing through `/verify` that was not scored, parallel guesses passing the limit,
odd numbers crashing a page, unlimited memory, the wrong one of two edits being replayed, a lock that hit neighbours,
and a demo shop whose weak spot used the scorer's own pattern, which would have made our results look too good.

Known and accepted: a thief who has the right password can use up the owner's code attempts for five minutes. The
alternative is unlimited guessing.

## G4: practice traffic, tuning and freezing

- **Simulated visitors** (`traffic/`): scripted customers, some with odd but honest habits such as old bookmarks, shared
  computers or a price-checking script, and scripted attackers.
- **Two separate sets.** We choose all settings on the *tuning* set. The *test* set has different visitors, written
  separately, and is opened only after the settings are locked. This is like not seeing the exam before you sit it.
- **Freezing**: a git tag, `params-frozen`, marks the locked version. The experiment program refuses to run if the
  important code or settings differ from that tag.
- **The analysis was written before the results**, so we could not bend it to fit them.
- **Two versions of the lawyer.** `E6` may release a few attackers, within the 2% limit. `E6-strict` released none on
  tuning data. The plain ID check (`E5`) releases none either, so only `E6-strict` can be compared with it fairly.

A bug found here is a good lesson. At first the lawyer looked far better than the ID check, but part of that gap came
from a mistake that made the ID check fail on shared computers. We fixed it, and the gap shrank.

The attacker who opens a real account (`T4r`) passes any ID check. No rule here stops that attacker from being released.
An ID check proves who you are, not that you mean well.

## G5: the parts that keep it running and moving

- **Operator**: watches for a sign of life from each part and reports when one goes silent. It never decides.
- **Commander**: decides what to do. It keeps at most three app instances and checks that limit before starting one.
- **Spinner**: starts and stops instances from a short approved list.
- **Rotator**: says when to move. The shop front gets a new address and port at random times, so a map drawn by an
  attacker goes out of date. The old one first finishes its work.
- **Two funnels**: one works, one waits with a copy of the notes. If the first dies, the second takes over with a higher
  number. Everyone ignores the lower number, so an old funnel that wakes up cannot cause harm.
- **Investigator**: reads the log after an incident and says breach, crash or "not sure".
- **Central**: gives the commander a pass that expires, and holds new rules until a person approves them. If Central is
  down, the shop stays open and nothing new is accepted.
