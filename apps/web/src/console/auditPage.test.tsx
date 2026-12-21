/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The audit table's Action cell, asserted from server-rendered markup.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { AuditAction } from "./auditPage.js";

describe("AuditAction", () => {
  it("leads with the description and puts the action code beneath it", () => {
    // The description is what a reader scans for; the dotted name is what they
    // type into the Actions filter, so it stays visible as a secondary line.
    const markup = renderToStaticMarkup(
      <AuditAction action="token.issued" description="Access token issued" />,
    );

    expect(markup).toBe(
      '<div class="signet-cell"><span>Access token issued</span>' +
        '<code class="signet-audit-action">token.issued</code></div>',
    );
  });

  it("shows the action code alone for an action with no description", () => {
    // An action the server no longer records has no description to lead with.
    const markup = renderToStaticMarkup(
      <AuditAction action="legacy.event" description={null} />,
    );

    expect(markup).toBe(
      '<div class="signet-cell">' +
        '<code class="signet-audit-action">legacy.event</code></div>',
    );
  });
});
