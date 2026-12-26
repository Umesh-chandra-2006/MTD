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
