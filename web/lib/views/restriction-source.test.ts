import assert from "node:assert/strict";
import { test } from "node:test";
import { canRestrictFrom, endpointKind, parseSource, restrictHref } from "./restriction-source.ts";

const event = { id: 41, action: "block", route_id: "login", client_address: "203.0.113.41" };

test("a refused event with an address offers the restriction and carries its id", () => {
  assert.equal(canRestrictFrom(event), true);
  assert.equal(canRestrictFrom({ ...event, action: "allow" }), false);
  assert.equal(canRestrictFrom({ ...event, client_address: "" }), false);
  assert.equal(canRestrictFrom({ ...event, client_address: "203.0.113.x" }), false);
  assert.equal(canRestrictFrom({ ...event, id: 0 }), false);
  assert.equal(
    restrictHref("/panel/restrictions", event),
    "/panel/restrictions/new?event=41&address=203.0.113.41&route=login",
  );
  assert.equal(
    restrictHref("/panel/restrictions", { ...event, route_id: "bad route", client_address: "2001:db8::1" }),
    "/panel/restrictions/new?event=41&address=2001%3Adb8%3A%3A1",
  );
});

test("the source is read from the query and anything malformed is dropped", () => {
  assert.deepEqual(parseSource(new URLSearchParams("event=41&address=203.0.113.41&route=login")), {
    event: "41",
    address: "203.0.113.41",
    route: "login",
  });
  assert.deepEqual(parseSource(new URLSearchParams("event=41&address=<script>&route=a b")), {
    event: "41",
    address: "",
    route: "",
  });
  for (const query of ["", "event=", "event=evt_1", "event=0", "event=-4", "address=203.0.113.41"]) {
    assert.equal(parseSource(new URLSearchParams(query)), null, query);
  }
});

test("an endpoint marker outside the known set reads as unknown", () => {
  assert.equal(endpointKind("provider"), "provider");
  assert.equal(endpointKind("override"), "override");
  assert.equal(endpointKind("custom"), "custom");
  assert.equal(endpointKind(""), "unknown");
  assert.equal(endpointKind(undefined), "unknown");
  assert.equal(endpointKind("somewhere"), "unknown");
});
