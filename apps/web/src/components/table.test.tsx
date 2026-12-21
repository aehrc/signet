/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The console's one table, asserted from server-rendered markup against Mere's
 * table contract.
 *
 * There is one rendering at every width: on a phone the table scrolls sideways
 * inside its wrap, which is keyboard-scrollable because the wrap is a named,
 * focusable region.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { Chips, DataTable, StatusBadge } from "./table.js";

import type { Column } from "./table.js";

/** A row of the fixture list below. */
interface Client {
  readonly clientId: string;
  readonly name: string;
  readonly status: string;
}

/** Two clients, one of them disabled so `inactive` has something to mark. */
const CLIENTS: readonly Client[] = [
  { clientId: "cardiac-risk", name: "Cardiac Risk", status: "active" },
  { clientId: "bulk", name: "Bulk Analytics", status: "disabled" },
];

/** The columns those clients are shown through. */
const COLUMNS: readonly Column<Client>[] = [
  { key: "name", header: "Client", cell: (client) => client.name },
  { key: "status", header: "Status", cell: (client) => client.status },
];

const markup = renderToStaticMarkup(
  <DataTable
    label="Clients"
    columns={COLUMNS}
    rows={CLIENTS}
    rowKey={(client) => client.clientId}
    inactive={(client) => client.status !== "active"}
    empty={<p>No clients registered</p>}
  />,
);

describe("DataTable", () => {
  it("wraps the table in a named region the keyboard can scroll", () => {
    expect(markup).toStartWith(
      '<div class="mere-table-wrap" tabindex="0" role="region" aria-label="Clients"><table class="mere-table">',
    );
  });

  it("heads every column with a column header", () => {
    expect(markup).toContain(
      '<thead><tr><th scope="col">Client</th><th scope="col">Status</th></tr></thead>',
    );
  });

  it("names each row with a row header in its first column", () => {
    expect(markup).toContain(
      '<th scope="row">Cardiac Risk</th><td>active</td>',
    );
  });

  it("mutes an inactive row and leaves an active one alone", () => {
    expect(markup).toContain(
      '<tr class="signet-row-inactive"><th scope="row">Bulk Analytics</th>',
    );
    expect(markup).toContain('<tr><th scope="row">Cardiac Risk</th>');
  });

  it("renders a single rendering, with no card list for phones", () => {
    expect(markup.match(/Cardiac Risk/g)).toHaveLength(1);
    expect(markup).not.toContain("<ul");
  });

  it("renders the placeholder instead of the table when there are no rows", () => {
    const empty = renderToStaticMarkup(
      <DataTable
        label="Clients"
        columns={COLUMNS}
        rows={[]}
        rowKey={(client) => client.clientId}
        empty={<p>No clients registered</p>}
      />,
    );
    expect(empty).toBe("<p>No clients registered</p>");
  });
});

describe("StatusBadge", () => {
  it("is a neutral Mere badge by default", () => {
    expect(renderToStaticMarkup(<StatusBadge>retired</StatusBadge>)).toBe(
      '<span class="mere-badge">retired</span>',
    );
  });

  it("maps each tone to its Mere status, error being danger", () => {
    const tones = [
      ["success", "mere-badge mere-badge-success"],
      ["warning", "mere-badge mere-badge-warning"],
      ["error", "mere-badge mere-badge-danger"],
      ["info", "mere-badge mere-badge-info"],
    ] as const;
    for (const [tone, className] of tones) {
      expect(
        renderToStaticMarkup(<StatusBadge tone={tone}>x</StatusBadge>),
      ).toBe(`<span class="${className}">x</span>`);
    }
  });
});

describe("Chips", () => {
  it("shows each value as code in a wrapping row", () => {
    expect(renderToStaticMarkup(<Chips values={["openid", "launch"]} />)).toBe(
      '<span class="signet-chips"><code class="signet-chip">openid</code><code class="signet-chip">launch</code></span>',
    );
  });

  it("says so when there is nothing to list", () => {
    expect(renderToStaticMarkup(<Chips values={[]} />)).toBe(
      '<span class="signet-muted">none</span>',
    );
  });
});
