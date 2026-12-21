import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { ImpactReport } from "@/lib/api/types.ts";
import { impactSummary } from "./impact.ts";

function base(): ImpactReport {
  return {
    state: "ready",
    candidate: { kind: "draft", revision: 3 },
    baseline: { id: "v1", label: "rev-1" },
    window: { from: "2026-12-18T00:00:00Z", to: "2026-12-19T00:00:00Z", hours: 24 },
    samples: {
      evaluated: 10,
      reliable: 7,
      masked: 3,
      events: { evaluated: 6, reliable: 4, masked: 2 },
      field_samples: { evaluated: 4, reliable: 3, masked: 1 },
      masked_reasons: { redacted: 2, truncated: 1 },
    },
    decisions: {
      changed: 5,
      allowed_to_refused: 3,
      refused_to_allowed: 2,
      observed_only: 1,
      routes: [
        {
          route_id: "search-v1",
          evaluated: 10,
          reliable: 7,
          masked: 3,
          allowed_to_refused: 3,
          refused_to_allowed: 2,
          observed_only: 1,
        },
      ],
      routes_omitted: 0,
    },
    sessions: { affected: 4, newly_refused: 2, newly_allowed: 1, unverified: 1 },
    tasks: {
      estimate: true,
      eligible_refusals: 8,
      addresses: 1,
      sessions: 2,
      temporary_tasks: 1,
      thresholds: { severity: "HIGH", count: 5, window_seconds: 120, duration_seconds: 600 },
    },
    limits: { max_events: 5000, max_samples: 300, max_versions: 6, time_limit_ms: 2000 },
    partial: { events_capped: false, samples_capped: false, time_limit_reached: false, skipped: 0 },
    generated_at: "2026-12-19T00:00:00Z",
  };
}

describe("impactSummary", () => {
  it("maps a ready report to a flat summary", () => {
    const summary = impactSummary(base());
    assert.equal(summary.state, "ready");
    assert.equal(summary.changed, 5);
    assert.equal(summary.allowedToRefused, 3);
    assert.equal(summary.refusedToAllowed, 2);
    assert.equal(summary.observedOnly, 1);
    assert.equal(summary.evaluated, 10);
    assert.equal(summary.reliable, 7);
    assert.equal(summary.masked, 3);
    assert.equal(summary.sessionsAffected, 4);
    assert.equal(summary.newlyRefused, 2);
    assert.equal(summary.newlyAllowed, 1);
    assert.equal(summary.temporaryTasks, 1);
    assert.equal(summary.eligibleRefusals, 8);
    assert.equal(summary.thresholdLabel, "5× in 120s → 600s");
    assert.equal(summary.routes.length, 1);
    assert.equal(summary.routesOmitted, 0);
    assert.deepEqual(summary.maskedReasons, { redacted: 2, truncated: 1 });
    assert.equal(summary.partial, false);
    assert.deepEqual(summary.partialReasons, []);
    assert.equal(summary.candidateLabel, "draft");
    assert.equal(summary.baselineLabel, "rev-1");
  });

  it("returns loading state when undefined", () => {
    assert.equal(impactSummary(undefined).state, "loading");
  });

  it("returns no_baseline when there is no published version", () => {
    const report = base();
    report.state = "no_baseline";
    report.baseline = null;
    const summary = impactSummary(report);
    assert.equal(summary.state, "no_baseline");
    assert.equal(summary.changed, 0);
  });

  it("returns no_candidate when the draft is empty", () => {
    const report = base();
    report.state = "no_candidate";
    const summary = impactSummary(report);
    assert.equal(summary.state, "no_candidate");
  });

  it("reports partial when any cap was reached", () => {
    const report = base();
    report.partial.events_capped = true;
    report.partial.time_limit_reached = true;
    const summary = impactSummary(report);
    assert.equal(summary.partial, true);
    assert.deepEqual(summary.partialReasons, ["events_capped", "time_limit_reached"]);
  });

  it("carries the version label for a versioned candidate", () => {
    const report = base();
    report.candidate = { kind: "version", id: "v2", label: "rev-2" };
    assert.equal(impactSummary(report).candidateLabel, "rev-2");
  });
});
