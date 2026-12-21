/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The endpoint frame's tab strip, asserted from server-rendered markup.
 *
 * Each tab is its own URL, so the strip is navigation rather than an ARIA tab
 * list: a named `nav` of links, with the current one marked by `aria-current`.
 * That attribute is also what Mere draws as the selected tab, so the accessible
 * state and the visual state cannot disagree.
 *
 * Author: John Grimes
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";

import { EndpointLayout } from "./endpointLayout.js";
import { keys } from "../api/queries.js";

import type { ConsoleContext } from "./consoleLayout.js";
import type { EndpointView } from "../api/types.js";
import type { EndpointKind } from "@signet/core";

/** An endpoint of the given kind, with only what the frame reads filled in. */
function endpointOf(kind: EndpointKind): EndpointView {
  return {
    slug: "fhir",
    name: "FHIR server",
    description: null,
    kind,
    audience: "https://fhir.example.org",
    issuer: "https://signet.example.org/t/demo/e/fhir",
    smartConfigurationUrl: null,
    status: "active",
    authMode: "local",
    consentMode: "always",
    isProduction: true,
    accessTokenTtl: 300,
    refreshTokenTtl: 3600,
    scopesSupported: [],
    userAccessBrandBundle: null,
    userAccessBrandIdentifier: null,
    loginMessage: null,
    capabilities: {},
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
  };
}

/**
 * Renders the frame at a path beneath the endpoint, with the endpoint already in
 * the query cache so the first render is the loaded one.
 */
function renderAt(path: string, kind: EndpointKind = "smart"): string {
  const queryClient = new QueryClient();
  queryClient.setQueryData(keys.endpoint("demo", "fhir"), endpointOf(kind));
  const consoleContext = {
    tenant: "demo",
    tenantName: "Demo",
    role: "admin",
  } as unknown as ConsoleContext;

  return renderToStaticMarkup(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route element={<Outlet context={consoleContext} />}>
            <Route
              path="/console/t/:tenant/e/:endpoint/*"
              element={<EndpointLayout />}
            />
          </Route>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** The markup of the tab strip alone. */
function tabStrip(markup: string): string {
  const match = /<nav class="mere-tabs"[^>]*>.*?<\/nav>/u.exec(markup);
  expect(match).not.toBeNull();
  return match?.[0] ?? "";
}

describe("EndpointLayout", () => {
  it("renders the tabs as a named navigation landmark of links", () => {
    const strip = tabStrip(renderAt("/console/t/demo/e/fhir"));

    expect(strip).toContain('aria-label="Endpoint"');
    expect(strip).not.toContain('role="tab');
    expect(strip.match(/<a [^>]*class="mere-tab[ "]/gu)).toHaveLength(8);
  });

  it("marks only the tab for the current page as current", () => {
    const strip = tabStrip(renderAt("/console/t/demo/e/fhir/keys"));
    const current = strip.match(/<a [^>]*aria-current="page"[^>]*>[^<]*/gu);

    expect(current).toHaveLength(1);
    expect(current?.[0]).toEndWith(">Keys");
  });

  it("keeps a tab current on the detail pages beneath it", () => {
    const strip = tabStrip(
      renderAt("/console/t/demo/e/fhir/clients/some-client"),
    );
    const current = strip.match(/<a [^>]*aria-current="page"[^>]*>[^<]*/gu);

    expect(current).toHaveLength(1);
    expect(current?.[0]).toEndWith(">Clients");
  });

  it("offers an OAuth endpoint no launch tab", () => {
    const strip = tabStrip(renderAt("/console/t/demo/e/fhir", "oauth"));

    expect(strip).not.toContain(">Launch<");
    expect(strip).toContain(">Trust<");
  });
});
