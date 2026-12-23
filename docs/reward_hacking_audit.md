# Process Reward Model (PRM) Reward-Hacking Audit

> [!NOTE]
> **Date:** 2026-07-21 | **Status:** Experimental scaffold audit (PRM is unused in enforcement; trained on 2 mined steps with $R^2 = -0.0029$).

## Summary

Before training the Process Reward Model (PRM) on the LinUCB bandit's reward signal, we audited whether optimizing thresholds against the EV1 static dataset is vulnerable to reward hacking.

The single-event EV1 dataset is susceptible to reward hacking if used as the sole fitness function: lowering `AUTO_DECIDE_THRESHOLD` can trivially maximize static signature blocks while failing to stop multi-step adversarial trajectories.

## Structural Mitigation

1. The EV2 simulated trajectory harness (`cmd/evalrunner -trajectory`) evaluates multi-step adversarial survival (up to 50 steps) alongside 10 legitimate workflows rather than isolated events.
2. `scripts/train_prm.py` consumes step-level trajectory labels rather than static EV1 cases.

## Current State

> [!WARNING]
> Both the PRM pipeline and `internal/bandit` remain experimental scaffolds and are not wired into runtime enforcement. No production training will occur without a substantially larger, live-evaluated trajectory dataset.
