/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The console frame's own form control, asserted from server-rendered markup.
 *
 * The tenant switcher is the one control in the console that is not built from
 * `components/fields.js`. It appears only for somebody who belongs to more than
 * one tenant, which the end-to-end stack does not seed, so a markup assertion is
 * what covers it.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { TenantSwitcher } from "./consoleLayout.js";

describe("TenantSwitcher", () => {
  const markup = renderToStaticMarkup(
    <TenantSwitcher
      tenant="demo"
      tenants={[
        { slug: "demo", name: "Demo", role: "admin" },
        { slug: "other", role: "viewer" },
      ]}
    />,
  );

  it("is a Mere select named for what it does", () => {
    // Mere's touch density makes it 44px tall and 16px on a phone, so opening
    // it does not zoom the page.
    expect(markup).toContain('class="mere-select signet-tenant-switcher"');
    expect(markup).toContain('aria-label="Switch tenant"');
  });

  it("selects the tenant the URL names", () => {
    expect(markup).toContain('value="demo"');
  });

  it("falls back to the slug for a tenant with no name", () => {
    expect(markup).toContain(">other</option>");
  });
});
