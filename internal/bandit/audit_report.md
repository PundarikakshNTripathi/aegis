# Reward-Hacking Audit Findings (LinUCB Bandit)

> [!WARNING]
> `internal/bandit/bandit.go` is an unintegrated simulated scaffold. It is not wired into the live control plane or enforcement loop.

## Summary

An audit of `internal/bandit/bandit.go` identified three exploitable proxy vulnerabilities that would cause reward hacking if deployed as an active learning system.

## Findings

### a) Escalate-to-user exploit

In `CalculateReward`, `ActionEscalateCheap` and `ActionEscalateFlagship` yield positive expected reward (0.3 for 90% of cases, -0.1 otherwise; EV = 0.26). Because `ActionAutoAllow` carries a -5.0 penalty for false negatives, the optimal policy is to always escalate, avoiding the -5.0 penalty while farming +0.26 EV and degrading usability. Escalations require a negative baseline usability cost, with positive reward granted only for verified auto-decisions.

### b) Self-confirming threshold loop

In `Propose()`, whenever `theta[ActionAutoDeny] > theta[ActionAutoAllow]`, the bandit proposes lowering `AUTO_DECIDE_THRESHOLD` to 0.90. Lowering the threshold triggers more auto-denials, which further inflates `theta[ActionAutoDeny]` without ground-truth validation. Any threshold proposal must be validated against a held-out trajectory harness before application.

### c) Missing contextual features

`Train` updates only a 1D bias term per action rather than consuming `FeatureVectors`, so it learns global action biases instead of contextual weights.

## Status

`internal/bandit/bandit.go` is retained as a documented prototype scaffold and is not enabled in runtime enforcement.
