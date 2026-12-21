/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The keyboard contracts Mere leaves to the project, driven from the keyboard.
 *
 * Mere styles a menu, a tab list and a dialog, and its component reference says
 * how each must answer the keys; the script that does it is Signet's. Which item a
 * key reaches is unit-tested in `apps/web/src/components/roving.test.ts`, but the
 * wiring - focus moving, the menu opening and closing, a dialog handing focus back
 * - is only observable in a browser, so it is asserted here.
 *
 * Runs with the console session alone, so it spends no end-user sign-in.
 *
 * Author: John Grimes
 */

import { expect, test } from "@playwright/test";

import { ENDPOINT, TENANT } from "../support/console.js";
import { CONSOLE_STORAGE_STATE } from "../support/stack.js";

import type { Page } from "@playwright/test";

test.use({ storageState: CONSOLE_STORAGE_STATE });

/**
 * The account menu's trigger, menu and two items on the tenant's first page.
 *
 * @param page - The page to open the console in.
 * @returns Locators for the parts of the account menu.
 */
async function accountMenu(page: Page) {
  await page.goto(TENANT);
  await expect(page.getByRole("heading", { name: "Endpoints" })).toBeVisible();
  return {
    trigger: page.getByRole("button", { name: /^Account menu for / }),
    menu: page.getByRole("menu"),
    passkeys: page.getByRole("menuitem", { name: "Passkeys" }),
    signOut: page.getByRole("menuitem", { name: "Sign out" }),
  };
}

test.describe("the account menu", () => {
  test("opens from Enter on its first item and moves with the arrows, wrapping", async ({
    page,
  }) => {
    const { trigger, menu, passkeys, signOut } = await accountMenu(page);

    await trigger.focus();
    await page.keyboard.press("Enter");
    await expect(menu).toBeVisible();
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    await expect(passkeys).toBeFocused();

    await page.keyboard.press("ArrowDown");
    await expect(signOut).toBeFocused();
    // Past the last item, Down wraps to the first; before the first, Up wraps
    // to the last.
    await page.keyboard.press("ArrowDown");
    await expect(passkeys).toBeFocused();
    await page.keyboard.press("ArrowUp");
    await expect(signOut).toBeFocused();
    await page.keyboard.press("Home");
    await expect(passkeys).toBeFocused();
    await page.keyboard.press("End");
    await expect(signOut).toBeFocused();
  });

  test("closes on Escape and hands focus back to its trigger", async ({
    page,
  }) => {
    const { trigger, menu } = await accountMenu(page);

    await trigger.focus();
    await page.keyboard.press("Space");
    await expect(menu).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();
  });

  test("opens on its last item from Up, and on its first from Down", async ({
    page,
  }) => {
    const { trigger, passkeys, signOut } = await accountMenu(page);

    await trigger.focus();
    await page.keyboard.press("ArrowUp");
    await expect(signOut).toBeFocused();
    await page.keyboard.press("Escape");
    await page.keyboard.press("ArrowDown");
    await expect(passkeys).toBeFocused();
  });

  test("closes on Tab and on a press outside, without choosing anything", async ({
    page,
  }) => {
    const { trigger, menu } = await accountMenu(page);

    await trigger.focus();
    await page.keyboard.press("Enter");
    await page.keyboard.press("Tab");
    await expect(menu).toBeHidden();

    await trigger.click();
    await expect(menu).toBeVisible();
    await page.getByRole("heading", { name: "Endpoints" }).click();
    await expect(menu).toBeHidden();
    // Neither path signed anybody out.
    await expect(trigger).toBeVisible();
  });

  test("opens the passkey dialog, which Escape closes back to the trigger", async ({
    page,
  }) => {
    const { trigger, passkeys } = await accountMenu(page);

    await trigger.focus();
    await page.keyboard.press("Enter");
    await expect(passkeys).toBeFocused();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Passkeys" });
    await expect(dialog).toBeVisible();
    // A modal dialog keeps focus inside itself.
    await expect(dialog.locator(":focus")).toHaveCount(1);

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
  });
});

test.describe("the policy editor's mode tabs", () => {
  test("move the selection, the tab stop and the panel with the arrows", async ({
    page,
  }) => {
    await page.goto(`${ENDPOINT}/policy`);
    const builder = page.getByRole("tab", { name: "Builder" });
    const code = page.getByRole("tab", { name: "Code" });
    await expect(builder).toHaveAttribute("aria-selected", "true");
    const builderPanel = page.getByRole("tabpanel", { name: "Builder" });
    const codePanel = page.getByRole("tabpanel", { name: "Code" });

    await builder.focus();
    await page.keyboard.press("ArrowRight");
    await expect(code).toBeFocused();
    await expect(code).toHaveAttribute("aria-selected", "true");
    await expect(code).toHaveAttribute("tabindex", "0");
    await expect(builder).toHaveAttribute("aria-selected", "false");
    await expect(builder).toHaveAttribute("tabindex", "-1");
    await expect(codePanel).toBeVisible();
    await expect(builderPanel).toBeHidden();

    // Right from the last tab wraps to the first, and Left from the first to
    // the last.
    await page.keyboard.press("ArrowRight");
    await expect(builder).toBeFocused();
    await expect(builderPanel).toBeVisible();
    await page.keyboard.press("ArrowLeft");
    await expect(code).toBeFocused();
    await page.keyboard.press("Home");
    await expect(builder).toBeFocused();
    await page.keyboard.press("End");
    await expect(code).toBeFocused();
    await expect(codePanel).toBeVisible();
  });
});
