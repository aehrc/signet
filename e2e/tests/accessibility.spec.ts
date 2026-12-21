/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Every surface, scanned by axe-core against WCAG 2.2 AA, in both themes.
 *
 * Mere's own finishing rule: axe reports no violations for the WCAG 2.2 AA rule
 * set in light and in dark, with each dialog and menu open in turn. The theme
 * follows the operating system, so each scan emulates the colour scheme rather
 * than setting an attribute, which is the path a reader's browser takes.
 *
 * A scan reads the page as it is, so each one waits for the page to say it has
 * arrived and for its spinners to go: a page scanned while its panels are loading
 * passes by having nothing in it. And each waits half a second after switching
 * the scheme, because Mere fades controls between colours and a contrast reading
 * taken during the fade is of a colour neither theme uses.
 *
 * Runs in the `chromium` project, at a desktop viewport. The phone layout is
 * `responsive.spec.ts`'s business, and axe's target-size rule would otherwise
 * report controls the bottom bar happens to overlap while scrolled.
 *
 * End-user sign-ins are budgeted (see `playwright.config.ts`): this file spends
 * one, on the launch that reaches the picker and the consent page, and scans both
 * themes on each page rather than signing in again per theme. The management
 * page's sign-in has an allowance of its own and costs nothing from the budget.
 *
 * Author: John Grimes
 */

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import {
  CONSOLE_PAGES,
  ENDPOINT,
  openAccountMenu,
  openPasskeyDialog,
  stubPasskeys,
} from "../support/console.js";
import { choosePatient, signIn, startLaunch } from "../support/launch.js";
import {
  CONSOLE_STORAGE_STATE,
  ISSUER,
  SEED,
  SIGNET,
} from "../support/stack.js";
import { signInToManage, USERS } from "../support/users.js";

import type { Locator, Page } from "@playwright/test";

/** axe's tags for the WCAG 2.2 AA rule set, every level and version below it. */
const WCAG_22_AA = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

/** Both themes Mere ships, which the operating system chooses between. */
const COLOUR_SCHEMES = ["light", "dark"] as const;

/** How long Mere takes to fade between themes, with room to spare. */
const THEME_FADE_MS = 500;

/** One axe violation, as much of it as a failure message needs. */
interface Violation {
  readonly id: string;
  readonly impact?: string | null;
  readonly help: string;
  readonly helpUrl: string;
  readonly nodes: readonly {
    readonly target: unknown;
    readonly failureSummary?: string;
  }[];
}

/**
 * Writes violations out as lines a person can act on.
 *
 * Each names the rule, its impact and where to read about it, then every element
 * that broke it with axe's own summary of how to fix it - so a failure in CI is
 * diagnosable from the log without re-running the scan.
 *
 * @param violations - axe's violations for one scan.
 * @returns One string per element per rule.
 */
function describeViolations(violations: readonly Violation[]): string[] {
  return violations.flatMap((violation) =>
    violation.nodes.map(
      (node) =>
        `${violation.id} (${violation.impact ?? "unknown"}): ${violation.help} <${violation.helpUrl}>\n` +
        `  at ${JSON.stringify(node.target)}\n` +
        `  ${(node.failureSummary ?? "").replaceAll("\n", "\n  ")}`,
    ),
  );
}

/**
 * Fails when axe finds a WCAG 2.2 AA violation on the page, in either theme.
 *
 * Both themes are scanned before anything is asserted, so a failure reports
 * every violation in both rather than stopping at the first theme.
 *
 * @param page - The page to scan, already navigated and settled, with whatever
 *   dialog or menu is under test open.
 * @param surface - What is being scanned, for the failure message.
 * @throws {Error} When either scan reports a violation.
 * @example
 * ```ts
 * await page.goto(`${ISSUER}/apps`);
 * await expectAccessible(page, "the developer portal");
 * ```
 */
async function expectAccessible(page: Page, surface: string): Promise<void> {
  const report: string[] = [];
  for (const colorScheme of COLOUR_SCHEMES) {
    await page.emulateMedia({ colorScheme });
    await page.waitForTimeout(THEME_FADE_MS);
    const results = await new AxeBuilder({ page })
      .withTags(WCAG_22_AA)
      .analyze();
    report.push(
      ...describeViolations(results.violations).map(
        (line) => `[${colorScheme}] ${line}`,
      ),
    );
  }
  expect(
    report,
    `axe found WCAG 2.2 AA violations on ${surface}:\n\n${report.join("\n\n")}`,
  ).toEqual([]);
}

/**
 * Waits for a page to have arrived: the heading on screen and no spinner left.
 *
 * @param page - The page to wait on.
 * @param heading - A heading the page shows once it has rendered.
 */
async function expectSettled(page: Page, heading: string | Locator) {
  await expect(
    typeof heading === "string"
      ? page.getByRole("heading", { name: heading }).first()
      : heading,
  ).toBeVisible();
  await expect(page.locator(".mere-spinner")).toHaveCount(0);
}

test.describe("the console", () => {
  test.use({ storageState: CONSOLE_STORAGE_STATE });

  for (const route of CONSOLE_PAGES) {
    test(`has no WCAG 2.2 AA violations on ${route.name}`, async ({ page }) => {
      await page.goto(route.url);
      await expectSettled(page, route.heading);
      await expectAccessible(page, route.name);
    });
  }

  test("has no WCAG 2.2 AA violations in the policy editor's code view", async ({
    page,
  }) => {
    await page.goto(`${ENDPOINT}/policy`);
    await expectSettled(page, "Policy");
    await page.getByRole("tab", { name: "Code" }).click();
    await expect(page.getByLabel("Policy document")).toBeVisible();
    await expectAccessible(page, "the policy editor's code view");
  });

  test("has no WCAG 2.2 AA violations on a user's detail page", async ({
    page,
  }) => {
    // Reached through the list: an end user's identifier is minted by the seed,
    // so there is no address to write down.
    await page.goto(USERS);
    await page.getByRole("link", { name: "Dr Casey Clinician" }).click();
    await expect(page.getByLabel("Display name")).toHaveValue(
      "Dr Casey Clinician",
    );
    await expectSettled(page, "Dr Casey Clinician");
    await expectAccessible(page, "a user's detail page");
  });

  test("has no WCAG 2.2 AA violations with the account menu open", async ({
    page,
  }) => {
    await page.goto(`${SIGNET}/console/t/demo`);
    await expectSettled(page, "Endpoints");
    await openAccountMenu(page);
    await expectAccessible(page, "the console with the account menu open");
  });

  test("has no WCAG 2.2 AA violations with the passkey dialog open", async ({
    page,
  }) => {
    await stubPasskeys(page);
    await page.goto(`${SIGNET}/console/t/demo`);
    await expectSettled(page, "Endpoints");
    await openPasskeyDialog(page);
    await expect(
      page.getByRole("rowheader", { name: "Work laptop" }),
    ).toBeVisible();
    await expectAccessible(page, "the passkey dialog");
  });
});

test.describe("the signed-out surfaces", () => {
  // Rendered rather than submitted, so none of these costs a sign-in.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("has no WCAG 2.2 AA violations on the console sign-in page", async ({
    page,
  }) => {
    await page.goto(`${SIGNET}/console`);
    await expect(page.getByLabel("Email")).toBeVisible();
    await expectAccessible(page, "the console sign-in page");
  });

  test("has no WCAG 2.2 AA violations on the developer portal", async ({
    page,
  }) => {
    await page.goto(`${ISSUER}/apps`);
    await expectSettled(page, "Register an app");
    await expectAccessible(page, "the developer portal");
  });

  test("has no WCAG 2.2 AA violations on the invitation page", async ({
    page,
  }) => {
    // Opened without a link's token, which is the page's refusal: the cheapest
    // state to reach, and the one with the most text in it. A working link needs
    // an account, an endpoint grant and an administrator, which
    // `invitations.spec.ts` already spends.
    await page.goto(`${SIGNET}/t/demo/invitation`);
    await expectSettled(page, page.getByRole("heading", { level: 1 }));
    await expectAccessible(page, "the invitation page");
  });
});

test.describe("the end-user pages", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("have no WCAG 2.2 AA violations from sign-in to consent", async ({
    page,
  }) => {
    // One launch, one sign-in, three pages: the budget allows one.
    await startLaunch(page);
    await expectSettled(page, "Sign in");
    await expectAccessible(page, "the end-user sign-in page");
    await signIn(page);

    await expectSettled(page, "Choose a record");
    await expectAccessible(page, "the record picker");
    await choosePatient(page, "pat-9");

    // Scanned and left undecided: a decision would add a grant that nothing
    // here needs, and the interaction simply expires.
    await expectSettled(page, "Allow access?");
    await expectAccessible(page, "the consent page");
  });

  test("have no WCAG 2.2 AA violations on the management page", async ({
    page,
  }) => {
    await page.goto(`${ISSUER}/manage`);
    await expectSettled(page, "Your app access");
    await expectAccessible(page, "the management page, signed out");

    await signInToManage(page, ISSUER, {
      username: SEED.username,
      password: SEED.password,
    });
    await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
    await expectSettled(page, "Your app access");
    await expectAccessible(page, "the management page, signed in");
  });
});
