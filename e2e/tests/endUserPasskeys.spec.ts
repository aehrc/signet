/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * End users' passkeys and self-service passwords, in a real browser.
 *
 * The integration suite drives these routes with a software authenticator of our own
 * making. What it cannot show is that a browser accepts the options the server
 * generates for an end user, that the management page and the authorization sign-in
 * page complete their ceremonies, and that the console lists and removes what the
 * person registered. Chromium's virtual authenticator, driven over CDP, is how that
 * is asserted headlessly.
 *
 * Each test makes its own account through the console, with the saved administrator
 * session, and gives it access to the seeded SMART endpoint. The end user's session
 * is the management page's own cookie, scoped to the endpoint's path, so it shares
 * the browser context with the console session without disturbing it.
 *
 * **The sign-in budget.** End-user sign-ins are rate limited per address and route.
 * This file spends two password sign-ins on `POST {iss}/manage/session` and one on
 * `POST {iss}/interaction/:sessionId/passkey`; the passkey routes each have an
 * allowance of their own, and the most this file spends on any of them is four, on
 * `POST {iss}/passkey/options`.
 *
 * Author: John Grimes
 */

import { expect, test } from "@playwright/test";

import { attachAuthenticator } from "../support/authenticator.js";
import { startLaunch } from "../support/launch.js";
import { CONSOLE_STORAGE_STATE, ISSUER } from "../support/stack.js";
import {
  addUser,
  giveAccess,
  PATHLING_NAME,
  signInToManage,
  uniqueUser,
} from "../support/users.js";

import type { TestUser } from "../support/users.js";
import type { Locator, Page } from "@playwright/test";

test.use({ storageState: CONSOLE_STORAGE_STATE });

/**
 * Creates an account with access to the seeded SMART endpoint.
 *
 * @param page - A console page, signed in as an administrator.
 * @param prefix - What the account is for.
 * @returns The account and the URL of its console detail page.
 */
async function accountWithAccess(
  page: Page,
  prefix: string,
): Promise<{ readonly user: TestUser; readonly detailUrl: string }> {
  const user = uniqueUser(prefix);
  await addUser(page, user);
  const detailUrl = page.url();
  await giveAccess(page, PATHLING_NAME);
  return { user, detailUrl };
}

/** The management page once somebody is signed in to it. */
async function expectSignedIn(page: Page, user: TestUser): Promise<void> {
  await expect(
    page.getByText(`Signed in as ${user.displayName}.`, { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Account security" }),
  ).toBeVisible();
}

/**
 * The panel with the given heading.
 *
 * Panels are found by the heading they contain. Scoping to one matters on the
 * management page, where the passkey and password panels each ask for the current
 * password. `.mere-panel` excludes the Account security section that encloses
 * both, which is a plain section because panels do not nest.
 *
 * @param page - The page holding the panel.
 * @param title - The panel's heading.
 */
function panel(page: Page, title: string): Locator {
  return page
    .locator("section.mere-panel")
    .filter({ has: page.getByRole("heading", { name: title, exact: true }) });
}

/** Registers a passkey from the management page's Account security section. */
async function registerPasskey(
  page: Page,
  password: string,
  name: string,
): Promise<void> {
  const passkeys = panel(page, "Passkeys");
  await passkeys.getByRole("button", { name: "Register a passkey" }).click();
  await passkeys.getByLabel("Current password").fill(password);
  await passkeys.getByLabel("Passkey name").fill(name);
  await passkeys.getByRole("button", { name: "Create passkey" }).click();
  await expect(passkeys.getByText(`Registered "${name}".`)).toBeVisible();
}

/** Signs out of the management page and waits for its sign-in form. */
async function signOutOfManage(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Username")).toBeVisible();
}

/** Fills the new password and its confirmation. */
async function chooseNewPassword(page: Page, password: string): Promise<void> {
  await page.getByLabel("New password", { exact: true }).fill(password);
  await page.getByLabel("Confirm new password").fill(password);
}

test.describe("end-user passkeys", () => {
  test("registers a passkey, signs in with it on both surfaces, and an administrator removes it", async ({
    page,
  }) => {
    const { user, detailUrl } = await accountWithAccess(page, "passkey-holder");
    const name = `Laptop ${String(Date.now())}`;
    const cdp = await attachAuthenticator(page);
    try {
      // Register from the management page, behind the current password.
      await signInToManage(page, ISSUER, user);
      await expectSignedIn(page, user);
      await registerPasskey(page, user.password, name);
      await expect(
        page.getByRole("row").filter({ hasText: name }).getByText("never"),
      ).toBeVisible();

      // Sign out, then back in with one gesture: nothing is typed.
      await signOutOfManage(page);
      await page
        .getByRole("button", { name: "Sign in with a passkey" })
        .click();
      await expectSignedIn(page, user);
      await expect(
        page.getByRole("row").filter({ hasText: name }).getByText("never"),
      ).toHaveCount(0);

      // The authorization sign-in page accepts the same passkey, and offers the way
      // to the management page in a new tab so the launch is not abandoned.
      await startLaunch(page);
      await expect(
        page.getByRole("heading", { name: "Sign in" }),
      ).toBeVisible();
      const manageLink = page.getByRole("link", {
        name: "Manage your account",
      });
      await expect(manageLink).toHaveAttribute("href", /\/manage$/);
      await expect(manageLink).toHaveAttribute("target", "_blank");
      await page
        .getByRole("button", { name: "Sign in with a passkey" })
        .click();
      await expect(
        page.getByRole("heading", { name: "Choose a record" }),
      ).toBeVisible();

      // The console lists the passkey on the account, and an administrator removes it.
      await page.goto(detailUrl);
      const passkeys = panel(page, "Passkeys");
      await expect(passkeys.getByRole("rowheader", { name })).toBeVisible();
      page.once("dialog", (dialog) => {
        void dialog.accept();
      });
      await passkeys.getByRole("button", { name: `Remove ${name}` }).click();
      await expect(passkeys.getByText("No passkeys")).toBeVisible();

      // The credential is still on the authenticator; the account no longer knows it.
      // The management session opened earlier is still live, so it is ended first.
      await page.goto(`${ISSUER}/manage`);
      await signOutOfManage(page);
      await page
        .getByRole("button", { name: "Sign in with a passkey" })
        .click();
      await expect(
        page.getByText("Those credentials were not accepted"),
      ).toBeVisible();
    } finally {
      await cdp.detach();
    }
  });

  test("changes a password with the current one or a passkey, and recovers a forgotten one", async ({
    page,
  }) => {
    const { user } = await accountWithAccess(page, "password-changer");
    const cdp = await attachAuthenticator(page);
    try {
      await signInToManage(page, ISSUER, user);
      await expectSignedIn(page, user);
      await registerPasskey(page, user.password, "Phone");

      // With the current password.
      const password = panel(page, "Password");
      await password.getByLabel("Current password").fill(user.password);
      await chooseNewPassword(page, `${user.password}-changed`);
      await password.getByRole("button", { name: "Change password" }).click();
      await expect(password.getByText("Password changed.")).toBeVisible();

      // With a passkey in place of the current password.
      await password
        .getByRole("button", { name: "Use a passkey instead" })
        .click();
      await expect(password.getByLabel("Current password")).toHaveCount(0);
      await chooseNewPassword(page, `${user.password}-by-passkey`);
      await password
        .getByRole("button", { name: "Change password with a passkey" })
        .click();
      await expect(password.getByText("Password changed.")).toBeVisible();

      // Forgotten: a new password, confirmed with the passkey, signs the person in.
      const recovered = `${user.password}-recovered`;
      await signOutOfManage(page);
      await page.getByRole("button", { name: "Forgot your password?" }).click();
      await chooseNewPassword(page, recovered);
      await page
        .getByRole("button", { name: "Continue with a passkey" })
        .click();
      await expect(page.getByText("Your new password is set")).toBeVisible();
      await expectSignedIn(page, user);

      // The recovered password is the one that now works.
      await signOutOfManage(page);
      await signInToManage(page, ISSUER, {
        username: user.username,
        password: recovered,
      });
      await expectSignedIn(page, user);
    } finally {
      await cdp.detach();
    }
  });
});
