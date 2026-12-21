/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The console's own chrome and pages, as functions and data.
 *
 * The header's account menu is the only way to the passkey dialog, and three
 * suites need it: `tests/passkeys.spec.ts` drives the ceremonies through it, and
 * `tests/responsive.spec.ts` and `tests/accessibility.spec.ts` open it to measure
 * a dialog no route can reach. The same two also sweep the same console pages.
 * One copy rather than several, so a change to a label or a route is one edit -
 * and so the duplication gate, which is at zero, stays met.
 *
 * Author: John Grimes
 */

import { expect } from "@playwright/test";

import { SIGNET } from "./stack.js";
import { USERS } from "./users.js";

import type { Page } from "@playwright/test";

/** The seeded tenant's console. */
export const TENANT = `${SIGNET}/console/t/demo`;

/** The endpoint every endpoint-scoped console route hangs off. */
export const ENDPOINT = `${TENANT}/e/pathling`;

/** A console page reachable by address, and how it says it has arrived. */
export interface ConsolePage {
  /** How a failure names the page. */
  readonly name: string;
  readonly url: string;
  /**
   * A heading the page shows once it has rendered. A heading rather than a
   * `load` event, because every one of these pages fetches what it shows.
   */
  readonly heading: string;
  /**
   * The policy editor and the launch simulator: the dense tools, which the
   * responsive spec measures one control at a time rather than in its sweep.
   */
  readonly dense?: true;
}

/** Every console page the seeded stack reaches by address. */
export const CONSOLE_PAGES: readonly ConsolePage[] = [
  { name: "the endpoint list", url: TENANT, heading: "Endpoints" },
  { name: "the audit trail", url: `${TENANT}/audit`, heading: "Audit" },
  {
    name: "tenant settings",
    url: `${TENANT}/settings`,
    heading: "Tenant settings",
  },
  { name: "the user list", url: USERS, heading: "Users" },
  { name: "the endpoint overview", url: ENDPOINT, heading: "Integration" },
  { name: "the client list", url: `${ENDPOINT}/clients`, heading: "Clients" },
  {
    name: "a client's detail",
    url: `${ENDPOINT}/clients/stub-app`,
    heading: "Registration",
  },
  {
    name: "the signing keys",
    url: `${ENDPOINT}/keys`,
    heading: "Signing keys",
  },
  {
    name: "the identity settings",
    url: `${ENDPOINT}/identity`,
    heading: "Identity provider",
  },
  {
    name: "the trust settings",
    url: `${ENDPOINT}/trust`,
    heading: "Trust and tickets",
  },
  {
    // Populated rather than empty, and that is the whole reason it is worth
    // sweeping. The seed files two requests with long, entirely legal values -
    // see `scripts/seedStack.mjs` - because this route used to be measurable only
    // in its empty state: the endpoint accepted no self-serve requests, so no
    // request could exist, and an empty queue fits any viewport.
    name: "the registration requests",
    url: `${ENDPOINT}/requests`,
    heading: "Registration requests",
  },
  {
    name: "the policy editor",
    url: `${ENDPOINT}/policy`,
    heading: "Policy",
    dense: true,
  },
  {
    name: "the launch simulator",
    url: `${ENDPOINT}/launch`,
    heading: "Launch simulator",
    dense: true,
  },
];

/**
 * Answers the passkey dialog's list with two fixed passkeys.
 *
 * A fixture rather than the account's own passkeys, and for a reason the empty
 * state cannot cover: each row's remove control is an icon and nothing else, and
 * the console session the suite saves holds no passkey - registering one needs a
 * virtual authenticator and is `tests/passkeys.spec.ts`'s business. The second
 * name is long on purpose, so a row has to wrap.
 *
 * @param page - A console page, before the dialog is opened.
 */
export async function stubPasskeys(page: Page): Promise<void> {
  await page.route("**/api/v1/account/passkeys", async (route) => {
    await route.fulfill({
      json: {
        passkeys: [
          {
            id: "11111111-2222-3333-4444-555555555555",
            name: "Work laptop",
            createdAt: "2026-08-01T09:15:00.000Z",
            lastUsedAt: "2026-08-14T22:41:00.000Z",
          },
          {
            id: "66666666-7777-8888-9999-000000000000",
            name: "Personal phone, enrolled at the Brisbane connectathon",
            createdAt: "2026-08-02T01:05:00.000Z",
            lastUsedAt: null,
          },
        ],
      },
    });
  });
}

/**
 * Opens the account menu in the header.
 *
 * @param page - A console page, signed in as a person rather than as a token.
 * @throws {Error} When the menu does not appear.
 */
export async function openAccountMenu(page: Page): Promise<void> {
  await page
    .getByRole("button", { name: new RegExp("Account menu", "i") })
    .click();
  await expect(page.getByRole("menu")).toBeVisible();
}

/**
 * Opens the passkey dialog from the account menu in the header.
 *
 * Returns once the dialog's heading is on screen, so a caller can act on the
 * dialog without racing the menu's own animation.
 *
 * @param page - A console page, signed in as a person rather than as a token.
 * @throws {Error} When the menu, the entry or the dialog does not appear.
 * @example
 * ```ts
 * await page.goto(`${SIGNET}/console/t/demo`);
 * await openPasskeyDialog(page);
 * ```
 */
export async function openPasskeyDialog(page: Page): Promise<void> {
  await openAccountMenu(page);
  // A `menuitem`, not a button: the account menu is an ARIA menu button.
  await page.getByRole("menuitem", { name: "Passkeys", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Passkeys", exact: true }),
  ).toBeVisible();
}
