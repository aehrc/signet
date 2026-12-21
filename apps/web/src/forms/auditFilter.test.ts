/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The audit browser's filter, as the toolbar holds it and as the API is asked.
 *
 * Author: John Grimes
 */

import { afterEach, beforeEach, describe, expect, it } from "bun:test";

import {
  auditFilterQuery,
  isAuditFilterActive,
  NO_AUDIT_FILTER,
} from "./auditFilter.js";

describe("auditFilterQuery", () => {
  // Pinned so that "local midnight" is a known instant rather than whatever zone
  // the machine running the suite happens to be in.
  let zone: string | undefined;
  beforeEach(() => {
    zone = process.env["TZ"];
    process.env["TZ"] = "Australia/Brisbane";
  });
  afterEach(() => {
    if (zone === undefined) {
      delete process.env["TZ"];
    } else {
      process.env["TZ"] = zone;
    }
  });

  it("asks for everything when nothing is set", () => {
    expect(auditFilterQuery(NO_AUDIT_FILTER)).toEqual({});
  });

  it("passes the endpoint and actor through as chosen", () => {
    expect(
      auditFilterQuery({
        ...NO_AUDIT_FILTER,
        endpointSlug: "fhir",
        actorType: "end-user",
      }),
    ).toEqual({ endpointSlug: "fhir", actorType: "end-user" });
  });

  it("splits the actions on commas and trims each one", () => {
    expect(
      auditFilterQuery({
        ...NO_AUDIT_FILTER,
        actions: " token.denied, authorize.denied ,",
      }),
    ).toEqual({ action: ["token.denied", "authorize.denied"] });
  });

  it("asks for no actions when the field holds only whitespace", () => {
    expect(auditFilterQuery({ ...NO_AUDIT_FILTER, actions: "   " })).toEqual(
      {},
    );
  });

  it("reads the since date as local midnight, not UTC midnight", () => {
    // Midnight on 1 August in Brisbane (UTC+10) is 14:00 the day before in UTC.
    // Parsing the bare date would give 2026-08-01T00:00:00.000Z, which in Brisbane
    // is ten in the morning and drops the events before it.
    expect(
      auditFilterQuery({ ...NO_AUDIT_FILTER, since: "2026-08-01" }),
    ).toEqual({ from: "2026-07-31T14:00:00.000Z" });
  });

  it("asks for no since date when the date is not one, rather than throwing", () => {
    // Chrome's date input accepts a five-digit year when it has no maximum, and a
    // throw here would happen during render and blank the whole console.
    expect(
      auditFilterQuery({ ...NO_AUDIT_FILTER, since: "20266-12-21" }),
    ).toEqual({});
  });
});

describe("isAuditFilterActive", () => {
  it("is false when nothing is set", () => {
    expect(isAuditFilterActive(NO_AUDIT_FILTER)).toBe(false);
  });

  it.each([
    ["endpointSlug", "fhir"],
    ["actorType", "system"],
    ["actions", "token.issued"],
    ["since", "2026-08-01"],
  ] as const)("is true when %s is set", (field, value) => {
    expect(isAuditFilterActive({ ...NO_AUDIT_FILTER, [field]: value })).toBe(
      true,
    );
  });

  it("is true while the actions field holds anything, even whitespace", () => {
    // The clear action is offered for whatever the operator can see in the
    // toolbar, so stray spaces can be cleared as well.
    expect(isAuditFilterActive({ ...NO_AUDIT_FILTER, actions: " " })).toBe(
      true,
    );
  });
});
