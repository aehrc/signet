/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The two frames, asserted from server-rendered markup.
 *
 * Static markup has no layout, so what is held here is the Mere structure each
 * frame asks for: the app shell's regions, the bottom bar's class and the
 * current destination's `aria-current`. That the browser then lays it out as a
 * bottom bar at 360px is measured by `e2e/tests/responsive.spec.ts`.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";

import { AppShell, CentredShell, NavItem } from "./appShell.js";
import { BrandingContext } from "./brandingContext.js";

/** Renders the console frame at `/t/demo/users`, with two destinations. */
function renderShell(): string {
  return renderToStaticMarkup(
    <MemoryRouter initialEntries={["/t/demo/users"]}>
      <AppShell
        title="Demo tenant"
        home="/t/demo"
        topbarEnd={<button type="button">Account</button>}
        navigation={
          <>
            <NavItem to="/t/demo" end icon={<svg />}>
              Endpoints
            </NavItem>
            <NavItem to="/t/demo/users" icon={<svg />}>
              Users
            </NavItem>
          </>
        }
      >
        <p>content</p>
      </AppShell>
    </MemoryRouter>,
  );
}

describe("AppShell", () => {
  const markup = renderShell();

  it("is a Mere app shell with a top bar and a main region", () => {
    expect(markup).toContain('class="mere-shell"');
    expect(markup).toContain('<header class="mere-topbar">');
    expect(markup).toContain('<main class="mere-main">');
  });

  it("links the brand and the title home", () => {
    expect(markup).toMatch(
      /<a class="mere-topbar-brand[^"]*" href="\/t\/demo"/,
    );
    expect(markup).toContain("Demo tenant");
  });

  it("puts the global controls at the end of the top bar", () => {
    expect(markup).toContain(
      '<div class="mere-topbar-end"><button type="button">Account</button></div>',
    );
  });

  it("lays the destinations out as a bottom bar on a phone", () => {
    // Four destinations is within the two to five Mere allows a bottom bar.
    expect(markup).toContain(
      '<nav class="mere-sidenav mere-sidenav-bottom" aria-label="Main">',
    );
    expect(markup).toContain('<ul class="mere-sidenav-list">');
  });

  it("marks the destination the reader is on, and only that one", () => {
    expect(markup).toMatch(
      /<a aria-current="page" class="mere-sidenav-link[^"]*" href="\/t\/demo\/users"/,
    );
    expect(markup.match(/aria-current="page"/g)).toHaveLength(1);
  });

  it("does not mark a parent route current when `end` is set", () => {
    // Endpoints is `/t/demo`, which every console page sits under.
    expect(markup).not.toMatch(/aria-current="page"[^>]*href="\/t\/demo"/);
  });

  it("puts the navigation before the main region, as Mere requires", () => {
    expect(markup.indexOf("mere-sidenav")).toBeLessThan(
      markup.indexOf("mere-main"),
    );
  });

  it("carries no drawer, so there is nothing to open on a phone", () => {
    expect(markup).not.toContain("drawer");
    expect(markup).not.toContain("Open navigation");
  });

  it("names the tenant in the top bar with text alone, not its logo", () => {
    // A logo at the top bar's height is too small to read, and beside the tenant's
    // name it says the same thing twice.
    const branded = renderToStaticMarkup(
      <MemoryRouter>
        <BrandingContext
          value={{
            name: "Demo tenant",
            logoUrl: "/t/demo/logo/light?v=1",
            darkLogoUrl: null,
          }}
        >
          <AppShell title="Demo tenant" home="/t/demo">
            <p>content</p>
          </AppShell>
        </BrandingContext>
      </MemoryRouter>,
    );
    expect(branded).not.toContain("<img");
    expect(branded).not.toContain("signet-brand-mark");
    // Nor the Signet wordmark, for a tenant without a logo.
    expect(markup).not.toContain("signet-wordmark");
  });
});

describe("AppShell without navigation", () => {
  const markup = renderToStaticMarkup(
    <MemoryRouter>
      <AppShell title="Signet">
        <p>content</p>
      </AppShell>
    </MemoryRouter>,
  );

  it("renders no side navigation at all", () => {
    expect(markup).not.toContain("mere-sidenav");
  });

  it("renders the brand as text rather than a link nowhere", () => {
    expect(markup).not.toContain("<a ");
  });
});

describe("CentredShell", () => {
  const markup = renderToStaticMarkup(
    <CentredShell title="Sign in" subtitle="To continue">
      <p>content</p>
    </CentredShell>,
  );

  it("is a main landmark holding one panel", () => {
    expect(markup).toContain('<main class="signet-centred">');
    expect(markup).toContain('class="mere-panel"');
  });

  it("titles the page with its only heading", () => {
    expect(markup).toMatch(/<h1[^>]*>Sign in<\/h1>/);
  });

  it("names the panel from its title", () => {
    const id = /<h1 id="([^"]+)"/.exec(markup)?.[1];
    expect(id).toBeDefined();
    expect(markup).toContain(`aria-labelledby="${id ?? ""}"`);
  });

  it("writes the subtitle as body-size prose, not as a hint", () => {
    // A hint is 13px on a phone; the sentence saying what is being asked of
    // the reader is prose, and reads at body size.
    expect(markup).toContain('<p class="signet-lede">To continue</p>');
  });
});
