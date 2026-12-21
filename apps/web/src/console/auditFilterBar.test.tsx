/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The audit filters, asserted from server-rendered markup against Mere's toolbar:
 * one row of compact controls above the table, each named without a visible label.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { AuditFilterBar } from "./auditFilterBar.js";
import { NO_AUDIT_FILTER } from "../forms/auditFilter.js";

import type { AuditFilter } from "../forms/auditFilter.js";

/** Does nothing; static markup never fires a handler. */
function ignore(): void {
  // Static markup never fires a change.
}

/** The toolbar's markup for a filter. */
function render(filter: AuditFilter): string {
  return renderToStaticMarkup(
    <AuditFilterBar
      filter={filter}
      endpoints={[
        { slug: "fhir", name: "FHIR server" },
        { slug: "terminology", name: "Terminology" },
      ]}
      onChange={ignore}
      onClear={ignore}
    />,
  );
}

/** The opening tag of the element whose `aria-label` is `name`. */
function controlNamed(markup: string, name: string): string {
  return (
    new RegExp(
      String.raw`<(input|select)\b[^>]*aria-label="${name}"[^>]*>`,
    ).exec(markup)?.[0] ?? ""
  );
}

describe("AuditFilterBar", () => {
  const empty = render(NO_AUDIT_FILTER);

  it("is a Mere toolbar, announced as the place to filter the trail", () => {
    expect(empty).toMatch(
      /^<div class="mere-toolbar" role="search" aria-label="Filter audit events">/,
    );
  });

  it("carries no visible labels or hints, which pushed the controls out of line", () => {
    expect(empty).not.toContain("mere-field");
    expect(empty).not.toContain("mere-label");
    expect(empty).not.toContain("mere-hint");
  });

  it("names the endpoint select and offers every endpoint after all of them", () => {
    expect(controlNamed(empty, "Endpoint")).toContain('class="mere-select"');
    expect(empty).toContain(
      '<option value="" selected="">All endpoints</option><option value="fhir">FHIR server</option><option value="terminology">Terminology</option>',
    );
  });

  it("names the actor select, whose first option says it is about actors", () => {
    expect(controlNamed(empty, "Actor")).toContain('class="mere-select"');
    expect(empty).toContain(
      '<option value="" selected="">Any actor</option><option value="admin-user">Administrator</option>',
    );
  });

  it("names the actions input and shows an example in place of a hint", () => {
    const actions = controlNamed(empty, "Actions");
    expect(actions).toContain('class="mere-input"');
    expect(actions).toContain('type="text"');
    expect(actions).toContain(
      'placeholder="Actions, for example token.denied"',
    );
  });

  it("asks for the since date with a date picker rather than a typed date", () => {
    const since = controlNamed(empty, "Since");
    expect(since).toContain('class="mere-input"');
    expect(since).toContain('type="date"');
  });

  it("stops the since year at four digits", () => {
    // Without a maximum, Chrome lets the year segment run to six digits.
    expect(controlNamed(empty, "Since")).toContain('max="9999-12-31"');
  });

  it("offers no clear action while nothing is filtered", () => {
    expect(empty).not.toContain("Clear filters");
    expect(empty).not.toContain("mere-toolbar-end");
  });

  it("offers to clear the filters at the end of the toolbar once one is set", () => {
    const filtered = render({ ...NO_AUDIT_FILTER, since: "2026-08-01" });
    expect(filtered).toContain(
      '<div class="mere-toolbar-end"><button type="button" class="mere-btn mere-btn-quiet">Clear filters</button></div>',
    );
  });

  it("shows the filter it is given", () => {
    const filtered = render({
      endpointSlug: "terminology",
      actorType: "system",
      actions: "token.issued",
      since: "2026-08-01",
    });
    expect(filtered).toContain(
      '<option value="terminology" selected="">Terminology</option>',
    );
    expect(filtered).toContain(
      '<option value="system" selected="">System</option>',
    );
    expect(controlNamed(filtered, "Actions")).toContain('value="token.issued"');
    expect(controlNamed(filtered, "Since")).toContain('value="2026-08-01"');
  });
});
