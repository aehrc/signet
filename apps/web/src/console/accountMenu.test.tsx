/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The account menu, asserted from server-rendered markup.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { AccountMenu } from "./accountMenu.js";

describe("AccountMenu", () => {
  const markup = renderToStaticMarkup(
    <AccountMenu
      label="alex@example.org"
      signingOut={false}
      onManagePasskeys={() => undefined}
      onSignOut={() => undefined}
    />,
  );

  it("opens a Mere menu from a quiet trigger named for the account", () => {
    expect(markup).toContain('aria-label="Account menu for alex@example.org"');
    expect(markup).toContain('aria-haspopup="menu"');
    expect(markup).toContain('class="mere-btn mere-btn-quiet"');
    expect(markup).toContain("lucide-chevron-down");
  });

  it("shows an account icon and the identity, which a phone hides", () => {
    // The label carries the class that hides it below 48rem; the trigger's
    // accessible name still names the account.
    expect(markup).toContain("lucide-circle-user");
    expect(markup).toContain(
      '<span class="signet-account-label signet-truncate">alex@example.org</span>',
    );
  });

  it("aligns the menu with the trigger's end, at the right of the top bar", () => {
    expect(markup).toContain('class="mere-menu mere-menu-end"');
  });

  it("offers passkeys and sign-out, each with its Lucide icon", () => {
    expect(markup).toMatch(/role="menuitem"[^>]*>.*lucide-key-round.*Passkeys/);
    expect(markup).toMatch(/role="menuitem"[^>]*>.*lucide-log-out.*Sign out/);
  });

  it("marks sign-out disabled while signing out", () => {
    const signingOut = renderToStaticMarkup(
      <AccountMenu
        label="alex@example.org"
        signingOut
        onManagePasskeys={() => undefined}
        onSignOut={() => undefined}
      />,
    );
    expect(signingOut).toContain('aria-disabled="true"');
  });

  it("gives a token, which has no account to manage, a bare sign-out button", () => {
    const bare = renderToStaticMarkup(
      <AccountMenu
        label="ci-token"
        signingOut={false}
        onSignOut={() => undefined}
      />,
    );
    expect(bare).not.toContain("mere-menu");
    expect(bare).toContain(
      '<button type="button" class="mere-btn mere-btn-quiet">Sign out</button>',
    );
  });
});
