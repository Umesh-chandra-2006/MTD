# Working rules

- Read SPEC.md first. It has authority over every other document here.
- legacy/mtd-poc is a scripted demo. Never cite its output, never edit it. Reuse only code you have tested.
- Never invent, tune or hide a result. Every number in the paper traces to a file in experiments/results.
- Never open test data before parameters are frozen and tagged.
- No Docker or Kubernetes on the local PC. Cluster work runs in GitHub Actions.
- Attack traffic targets only containers this repo starts, on an isolated network.
- Keep the repo private. Never push elsewhere, publish or change visibility.
- Commit after each working step. Update PROGRESS.md with: done, next, blocked, assumptions.
- The owner is new to cybersecurity. Explain decisions in simple words in docs/EXPLAIN.md as you build.
- No em dashes in any document or comment.
