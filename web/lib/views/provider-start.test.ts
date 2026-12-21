import assert from "node:assert/strict";
import { test } from "node:test";
import { START_SAMPLING, capValid, startCandidate, startUpdate } from "./provider-start.ts";

const limits = { timeout_seconds: 10, calls_per_minute: 60, intake_per_minute: 600, queue: 1024 };
const off = { enabled: false, random_per_million: 0, uncertain_per_million: 0, per_minute: 0, queue: 0 };

test("a stored connection that is not in use is offered, one that is in use is not", () => {
  const local = { provider: "local", external_calls: false };
  assert.equal(startCandidate(local, []), null);
  assert.equal(startCandidate(local, [{ kind: "celeris", configured: false }]), null);
  assert.equal(
    startCandidate(local, [
      { kind: "celeris", configured: false },
      { kind: "openai_compatible", configured: true },
    ]),
    "openai_compatible",
  );
  assert.equal(
    startCandidate({ provider: "celeris", external_calls: false }, [{ kind: "celeris", configured: true }]),
    "celeris",
  );
  assert.equal(
    startCandidate({ provider: "celeris", external_calls: true }, [{ kind: "celeris", configured: true }]),
    null,
  );
});

test("the one-step start switches everything on and keeps what was already set", () => {
  const fresh = startUpdate(
    { required_acknowledgement: "ack-text", sampling: off, limits },
    "celeris",
    " 1.50 ",
  );
  assert.deepEqual(fresh, {
    provider: "celeris",
    external_calls: true,
    acknowledgement: "ack-text",
    privacy_confirmed: true,
    draft_assist: true,
    traffic_review: true,
    monthly_cap: "1.50",
    sampling: START_SAMPLING,
    limits,
  });
  assert.equal(START_SAMPLING.enabled, true);
  assert.ok(START_SAMPLING.per_minute > 0 && START_SAMPLING.queue > 0);
  const own = { enabled: true, random_per_million: 5, uncertain_per_million: 7, per_minute: 9, queue: 11 };
  assert.deepEqual(
    startUpdate({ required_acknowledgement: "a", sampling: own, limits }, "celeris", "2").sampling,
    own,
  );
});

test("the cap of the one-step start is a positive amount", () => {
  for (const text of ["1", "0.5", "25.00", " 3 ", "0.000000001"]) {
    assert.equal(capValid(text), true, text);
  }
  for (const text of ["", "0", "0.0", "-1", "abc", "1,5", "1e3", "1.0000000001", "10000000"]) {
    assert.equal(capValid(text), false, text);
  }
});
