/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * What "renders well on a phone" means, as assertions.
 *
 * This file runs only under the `mobile` project, at the 360x780 viewport the
 * feature is specified against. The two claims it exists to prove are layout
 * facts, and a layout fact is only measurable in a browser that has laid the
 * page out: no unit test can tell you whether a page scrolls sideways.
 *
 * Horizontal overflow is asserted as `scrollWidth <= clientWidth` on the root
 * element and on the body, which is the definition of the page scrolling
 * sideways and needs no knowledge of the page under test. It deliberately says
 * nothing about inner containers: a table, a code block or a diff is *allowed*
 * to scroll inside itself, and an assertion that walked every element's
 * bounding box would report those as failures by design.
 *
 * The `mobile` project emulates a touch screen, so Mere applies its touch density
 * here: controls take `--size-control` (44px) and small controls
 * `--size-control-sm` (36px), and body text is 16px. The floors below are Mere's
 * own finishing rule for touch, measured rather than assumed.
 *
 * Author: John Grimes
 */

import { expect, test } from "@playwright/test";

import {
  CONSOLE_PAGES,
  ENDPOINT,
  openPasskeyDialog,
  stubPasskeys,
} from "../support/console.js";
import {
  choosePatient,
  completedTokenResponse,
  decideConsent,
  signIn,
  startLaunch,
} from "../support/launch.js";
import {
  CONSOLE_STORAGE_STATE,
  ISSUER,
  SEED,
  SIGNET,
} from "../support/stack.js";
import { USERS } from "../support/users.js";

import type { Locator, Page } from "@playwright/test";

/**
 * The smallest tap target a touch surface may offer, in CSS pixels.
 *
 * 44x44 is the WCAG 2.2 AAA target size, Apple's Human Interface Guidelines
 * minimum, and Mere's `--size-control` under touch.
 */
const MINIMUM_TAP_TARGET = 44;

/**
 * The smallest tap target for one of Mere's small variants, in CSS pixels.
 *
 * Mere's finishing rule for touch is "every control is at least 44px high, or
 * 36px for a small variant", and adopting it rather than holding everything at
 * 44px was a deliberate decision: the small variant exists for table rows, tight
 * toolbars and icon buttons, where a 44px control would push a row's other cells
 * off the screen. 36px is `--size-control-sm` under touch, comfortably above WCAG
 * 2.2's AA target size of 24px.
 *
 * Two kinds of element take it, and nothing else does: a control carrying
 * `mere-btn-sm`, and a `label.mere-check`, which Mere sizes as a small control
 * because it is the target of the 20px checkbox or radio it wraps. See
 * {@link SMALL_TARGETS}.
 */
const MINIMUM_SMALL_TAP_TARGET = 36;

/** The elements held to {@link MINIMUM_SMALL_TAP_TARGET} rather than 44px. */
const SMALL_TARGETS = ".mere-btn-sm, label.mere-check";

/**
 * The smallest text a control or running prose may render on a phone, in CSS
 * pixels.
 *
 * 16 is not a readability figure, it is a browser threshold: mobile Safari and
 * Chrome for Android zoom the page when they focus a field whose text is smaller
 * than this, and neither zooms back out when the field is left. FR-004 fixed it,
 * and Mere's touch density sets body text and inputs to it.
 *
 * What the floor covers, and what it deliberately does not, follows Mere's type
 * scale. It covers text the reader enters and running prose - descriptions,
 * empty states, alerts - which Mere sets at body size. It does not cover the
 * annotation layer: hints beside a control (`mere-hint`), field errors
 * (`mere-error`), badges (`mere-badge`) and code or monospace values, which Mere
 * sets a step smaller on purpose. The first is measured by
 * {@link expectNoAutoZoom}, because it is the one with a mechanical consequence;
 * the second by {@link expectProseReadable}, because a reading nothing checks is
 * a reading that drifts.
 */
const MINIMUM_CONTROL_TEXT = 16;

/** How wide an element's content is, against how wide the element itself is. */
interface Extent {
  readonly scrollWidth: number;
  readonly clientWidth: number;
}

/**
 * As much of an element as reading its computed font size needs.
 *
 * Reached through the element's own document rather than a bare `getComputedStyle`
 * for the same reason {@link Extent} exists: this package names no DOM library, so
 * the shape the callback relies on is declared where it is used, and typechecked.
 */
interface Styled {
  readonly ownerDocument: {
    readonly defaultView: {
      readonly getComputedStyle: (element: object) => {
        readonly fontSize: string;
        readonly overflowX: string;
      };
    };
  };
}

/**
 * As much of an element as deciding whether it carries text of its own needs.
 *
 * Declared here for the same reason {@link Styled} is: the package names no DOM
 * library, so the shape the callback relies on is written down where it is used.
 */
interface Prose extends Styled {
  readonly closest: (selector: string) => object | null;
  readonly childNodes: Iterable<{
    readonly nodeType: number;
    readonly textContent: string | null;
  }>;
}

/**
 * Measures one element's content width against its own width.
 *
 * Read through a locator rather than from `document` in a bare
 * `page.evaluate`, because this package names no DOM library - typing the
 * callback's own parameter is what keeps the measurement checked.
 *
 * @param locator - The element to measure. Must resolve to exactly one node.
 * @returns Its scroll width and client width, in CSS pixels.
 */
async function extentOf(locator: Locator): Promise<Extent> {
  return await locator.evaluate((element: Extent) => ({
    scrollWidth: element.scrollWidth,
    clientWidth: element.clientWidth,
  }));
}

/**
 * Fails when the page body can be scrolled sideways.
 *
 * Both the root element and the body are checked: a child wide enough to push
 * the document out shows up on the root, and a body with its own width or
 * padding overflow shows up on the body, and neither implies the other.
 *
 * @param page - The page to measure, already navigated and settled.
 * @throws {Error} When either element's content is wider than the element.
 * @example
 * ```ts
 * await page.goto(`${SIGNET}/console/t/demo/e/pathling/clients`);
 * await expectNoPageOverflow(page);
 * ```
 */
export async function expectNoPageOverflow(page: Page): Promise<void> {
  const root = await extentOf(page.locator("html"));
  expect(
    root.scrollWidth,
    `the document scrolls sideways at ${String(root.clientWidth)}px`,
  ).toBeLessThanOrEqual(root.clientWidth);

  const body = await extentOf(page.locator("body"));
  expect(
    body.scrollWidth,
    `the body scrolls sideways at ${String(body.clientWidth)}px`,
  ).toBeLessThanOrEqual(body.clientWidth);
}

/**
 * As much of an element as testing it against a selector needs.
 *
 * Declared here for the same reason {@link Styled} is: the package names no DOM
 * library, so the shape the callback relies on is written down where it is used.
 */
interface Matchable {
  readonly matches: (selector: string) => boolean;
}

/**
 * Fails when any visible element matching the selector is too small to tap.
 *
 * Each element is held to 44px, or to 36px when it is one of Mere's small
 * variants ({@link SMALL_TARGETS}). The floor is chosen per element rather than
 * per selector, so a sweep over every control holds a full-size button to 44px
 * even where the row beside it is allowed 36px.
 *
 * Hidden elements are skipped rather than failed: a dialog that has not been
 * opened and a menu that is closed have no box to measure, and asserting on them
 * would report a size failure for something nobody can touch. The match itself
 * is asserted to be non-empty, so a selector that has gone stale fails here
 * rather than passing by measuring nothing.
 *
 * @param page - The page to measure, already navigated and settled.
 * @param selector - The interactive elements to sample.
 * @throws {Error} When the selector matches nothing, or when a visible match is
 *   under its floor in either dimension.
 * @example
 * ```ts
 * await expectTapTargets(page, BOTTOM_BAR_ENTRIES);
 * ```
 */
export async function expectTapTargets(
  page: Page,
  selector: string,
): Promise<void> {
  const targets = page.locator(selector);
  const count = await targets.count();
  expect(count, `nothing matched ${selector}`).toBeGreaterThan(0);

  for (let index = 0; index < count; index++) {
    const target = targets.nth(index);
    if (!(await target.isVisible())) {
      continue;
    }
    const box = await target.boundingBox();
    const small = await target.evaluate(
      (element: Matchable, smallTargets: string) =>
        element.matches(smallTargets),
      SMALL_TARGETS,
    );
    const floor = small ? MINIMUM_SMALL_TAP_TARGET : MINIMUM_TAP_TARGET;
    const name =
      (await target.getAttribute("aria-label")) ??
      (await target.textContent())?.trim() ??
      selector;
    expect(box, `${selector} #${String(index)} has no box`).not.toBeNull();
    expect(
      box?.width ?? 0,
      `"${name}" is narrower than ${String(floor)}px`,
    ).toBeGreaterThanOrEqual(floor);
    expect(
      box?.height ?? 0,
      `"${name}" is shorter than ${String(floor)}px`,
    ).toBeGreaterThanOrEqual(floor);
  }
}

/**
 * Everything a thumb has to hit.
 *
 * Three kinds of control. `a[href]` rather than a class, because a sampler that
 * matched only anchors styled as buttons would miss the bare link - the one at
 * risk of being a line of text tall - and a sampler that cannot match the
 * failing element cannot fail on it.
 *
 * `label.mere-check` is a checkbox's or a radio's tap target: the box itself is
 * deliberately left at Mere's icon size and the label wrapped around it is what a
 * thumb aims at, so the label is the thing worth measuring and the box is not.
 * Mere sizes it as a small control, so it is held to 36px.
 *
 * A field's caption - a `label.mere-label` pointing at an input by `for` - is
 * deliberately absent. It is a line of text that happens to focus the control
 * when tapped, not a control in its own right, and the control it names is
 * measured through {@link ENTRY_FIELDS}.
 *
 * The one exemption is an anchor inside a paragraph, written as `:not(p a)` so
 * that it exempts the position rather than the element - the same component
 * outside a paragraph is still measured. This is WCAG 2.5.8's own "inline"
 * exception: a target "in a sentence, or whose size is otherwise constrained by
 * the line-height of non-target text". Two anchors are in that position - the
 * portal address inside the requests page's description, and the specification
 * citations inside the policy presets' "Contract:" lines - and giving either a
 * 44px box would break the sentence it sits in rather than make it easier to
 * hit.
 *
 * The text inputs are measured by the same helper through {@link ENTRY_FIELDS},
 * separately, because a field that is too short and a button that is too small
 * are different defects with different fixes and reading one failure should not
 * hide the other.
 */
const CONTROLS = "button, a[href]:not(p a), label.mere-check";

/**
 * The text entry controls.
 *
 * Checkboxes and radios are absent: each is measured through the
 * `label.mere-check` that wraps it, which is its target (see {@link CONTROLS}).
 */
const ENTRY_FIELDS =
  "input:not([type='checkbox']):not([type='radio']), select, textarea";

/**
 * Fails when any visible entry control renders text a mobile browser would zoom.
 *
 * Measured rather than asserted on a class, because a class is only a request: a
 * control sized through a more specific selector, or inside a container that sets
 * its own size, carries a class that is in the markup and not in the layout.
 * `getComputedStyle` is the only thing that knows which won.
 *
 * A page with no entry controls passes rather than failing. The pages that carry
 * them assert separately, through {@link expectTapTargets}, that the selector
 * matched something, so a selector that goes stale still fails somewhere.
 *
 * @param page - The page to measure, already navigated and settled.
 * @throws {Error} When a visible input, select or textarea renders under 16px.
 * @example
 * ```ts
 * await page.goto(`${ISSUER}/apps`);
 * await expectNoAutoZoom(page);
 * ```
 */
export async function expectNoAutoZoom(page: Page): Promise<void> {
  const fields = page.locator(ENTRY_FIELDS);
  const count = await fields.count();

  for (let index = 0; index < count; index++) {
    const field = fields.nth(index);
    if (!(await field.isVisible())) {
      continue;
    }
    const size = await field.evaluate((element: Styled) =>
      Number.parseFloat(
        element.ownerDocument.defaultView.getComputedStyle(element).fontSize,
      ),
    );
    const name =
      (await field.getAttribute("aria-label")) ??
      (await field.getAttribute("name")) ??
      `${ENTRY_FIELDS} #${String(index)}`;
    expect(
      size,
      `"${name}" renders at ${String(size)}px, which a mobile browser zooms`,
    ).toBeGreaterThanOrEqual(MINIMUM_CONTROL_TEXT);
  }
}

/**
 * Running prose, measured against the 16px floor.
 *
 * FR-004's floor covers more than the fields a browser zooms: prose addressed to
 * the reader - descriptions, empty states, alerts, status messages - which Mere
 * sets at body size, and so at 16px on a touch screen. That reading is only
 * worth writing down if something checks it, so this is where prose lives
 * structurally ({@link PROSE}):
 *
 * - `p`, which this product uses for prose.
 * - `li`, for prose that comes as a list: the simulator reports each refused
 *   scope and the reason it was refused as one list item.
 * - `.mere-label` and `legend`, the captions above a control and above a group
 *   of them. Not prose in the strict sense, but read the same way and sized the
 *   same way.
 * - `[data-prose]`, for the two lines that cannot be a `p`: a rule card's
 *   summary and its description sit inside the `button` that expands the card,
 *   whose content model admits no paragraph.
 *
 * Anything inside Mere's annotation layer ({@link ANNOTATIONS}) is exempt, which
 * is Mere's type scale rather than a loophole: a hint beside a control, a field's
 * error, a badge, and a value shown exactly in code or a monospace face are set
 * a step below body size on purpose. The exemption is tested with `closest`, so
 * it covers the element and everything inside one.
 *
 * Measured on the element that carries the text rather than on the text, so a
 * paragraph that sets a small size and holds a `code` child is reported against
 * the paragraph, which is where the class that caused it lives. An element with
 * no text of its own is skipped for the same reason: a list item whose every
 * word is inside a button governs nothing with its own size, and failing on it
 * would be reporting a number nobody can read.
 *
 * @param page - The page to measure, already navigated and settled.
 * @throws {Error} When visible prose renders under 16px.
 * @example
 * ```ts
 * await page.goto(`${ENDPOINT}/policy`);
 * await expectProseReadable(page);
 * ```
 */
export async function expectProseReadable(page: Page): Promise<void> {
  const passages = page.locator(PROSE);
  const count = await passages.count();

  for (let index = 0; index < count; index++) {
    const passage = passages.nth(index);
    if (!(await passage.isVisible())) {
      continue;
    }
    const measured = await passage.evaluate(
      (element: Prose, annotations: string) => ({
        annotation: element.closest(annotations) !== null,
        // 3 is `Node.TEXT_NODE`, spelled as its value because this package names
        // no DOM library and so has no `Node` to read it from.
        carriesText: [...element.childNodes].some(
          (node) =>
            node.nodeType === 3 && (node.textContent ?? "").trim() !== "",
        ),
        size: Number.parseFloat(
          element.ownerDocument.defaultView.getComputedStyle(element).fontSize,
        ),
      }),
      ANNOTATIONS,
    );
    if (measured.annotation || !measured.carriesText) {
      continue;
    }
    const text = (await passage.textContent())?.trim() ?? "";
    expect(
      measured.size,
      `"${text.slice(0, 60)}" renders at ${String(measured.size)}px, under the 16px floor`,
    ).toBeGreaterThanOrEqual(MINIMUM_CONTROL_TEXT);
  }
}

/** Where prose lives in this product's markup. See {@link expectProseReadable}. */
const PROSE = "p, li, .mere-label, legend, [data-prose]";

/**
 * Mere's annotation layer, exempt from the prose floor: hints, field errors,
 * badges, and code or monospace values. See {@link expectProseReadable}.
 */
const ANNOTATIONS =
  ".mere-hint, .mere-error, .mere-badge, code, pre, kbd, samp, .signet-mono";

/**
 * Asserts a page is readable and operable at the mobile viewport.
 *
 * @param page - The page to measure, already navigated and settled.
 * @throws {Error} When the page scrolls sideways or carries an undersized control.
 */
async function expectUsableOnAPhone(page: Page): Promise<void> {
  await expectNoPageOverflow(page);
  await expectTapTargets(page, CONTROLS);
  await expectNoAutoZoom(page);
  await expectProseReadable(page);
}

test.describe("end-user surfaces", () => {
  test("carry a SMART launch through to a token at 360px", async ({ page }) => {
    // ---- Sign in ------------------------------------------------------------
    await startLaunch(page);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await expectUsableOnAPhone(page);
    // A field under 44px is a field a thumb misses, and one whose text is under
    // 16px is one mobile Safari zooms into and never zooms back out of.
    await expectTapTargets(page, ENTRY_FIELDS);
    await signIn(page);

    // ---- Pick the record ----------------------------------------------------
    await expect(
      page.getByRole("heading", { name: "Choose a record" }),
    ).toBeVisible();
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
    await choosePatient(page, "pat-9");

    // ---- Consent ------------------------------------------------------------
    await expect(
      page.getByRole("heading", { name: "Allow access?" }),
    ).toBeVisible();
    await expectUsableOnAPhone(page);
    // Both decisions are on screen, not just the one the layout had room for.
    await expect(
      page.getByRole("button", { name: "Allow", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Deny", exact: true }),
    ).toBeVisible();
    // Every scope the app asked for is readable, technical string included.
    const scopes = page.locator("main ul li");
    expect(await scopes.count()).toBeGreaterThan(0);
    await decideConsent(page, "Allow");

    // ---- Back at the app ----------------------------------------------------
    const tokenResponse = await completedTokenResponse(page);
    expect(tokenResponse["patient"]).toBe("pat-9");

    // ---- The manage page, now that there is something on it -----------------
    // A separate credential from the one just used: the management endpoint has
    // its own session, and its own rate-limit allowance, so signing in here
    // costs nothing from the interaction budget.
    await page.goto(`${ISSUER}/manage`);
    await expect(
      page.getByRole("heading", { name: "Your app access" }),
    ).toBeVisible();
    await expectUsableOnAPhone(page);
    await page.getByLabel("Username").fill(SEED.username);
    await page.getByLabel("Password").fill(SEED.password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();

    // The grant the journey above just created, with its withdrawal control.
    await expect(
      page.getByRole("button", { name: "Withdraw access" }).first(),
    ).toBeVisible();
    await expectUsableOnAPhone(page);
  });

  test("offer the developer portal at 360px", async ({ page }) => {
    await page.goto(`${ISSUER}/apps`);
    await expect(
      page.getByRole("heading", { name: "Register an app" }),
    ).toBeVisible();
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });
});

/**
 * The console routes swept at the mobile viewport.
 *
 * Each says it has arrived with a heading rather than a `load` event, because
 * every one of these pages fetches what it shows: measuring a page whose panels
 * are still spinners would report that an empty column fits, which is true and
 * worthless.
 *
 * The policy and launch pages are deliberately absent. They are the feature's
 * third story - the dense tools - and sweeping them here would report their
 * defects against this story's fixes; "dense tools" below measures them.
 */
const CONSOLE_ROUTES = CONSOLE_PAGES.filter((route) => route.dense !== true);

/**
 * The console's destinations, in the order the navigation lists them.
 *
 * Four, which is within the two to five Mere allows a bottom bar. "Settings"
 * rather than the page's own "Tenant settings", because a bottom bar's label is
 * one word or two short ones.
 */
const DESTINATIONS = ["Endpoints", "Users", "Audit", "Settings"] as const;

/** The console's navigation entries, which below 48rem are the bottom bar. */
const BOTTOM_BAR_ENTRIES = "nav.mere-sidenav-bottom a.mere-sidenav-link";

/**
 * The console's main navigation, by its role and name.
 *
 * @param page - A console page.
 * @returns The `nav` landmark holding the destinations.
 */
function mainNavigation(page: Page): Locator {
  return page.getByRole("navigation", { name: "Main" });
}

test.describe("console surfaces", () => {
  // The saved administrator session, so none of this spends an end-user sign-in
  // from the per-minute budget the suite's config documents.
  test.use({ storageState: CONSOLE_STORAGE_STATE });

  for (const route of CONSOLE_ROUTES) {
    test(`fits ${route.name} on a phone`, async ({ page }) => {
      await page.goto(route.url);
      await expect(
        page.getByRole("heading", { name: route.heading }).first(),
      ).toBeVisible();

      await expectUsableOnAPhone(page);
      await expectTapTargets(page, BOTTOM_BAR_ENTRIES);
    });
  }

  test("puts the destinations in a bottom bar and navigates by touch", async ({
    page,
  }) => {
    await page.goto(`${SIGNET}/console/t/demo`);
    await expect(
      page.getByRole("heading", { name: "Endpoints" }),
    ).toBeVisible();

    // At the foot of the viewport, where a thumb reaches, and always there:
    // nothing has to be opened before a destination can be reached.
    const viewportHeight = page.viewportSize()?.height ?? 0;
    const bar = await mainNavigation(page).boundingBox();
    expect(bar, "the navigation has no box").not.toBeNull();
    expect(
      Math.abs((bar?.y ?? 0) + (bar?.height ?? 0) - viewportHeight),
      "the navigation is not at the foot of the viewport",
    ).toBeLessThanOrEqual(1);

    for (const destination of DESTINATIONS) {
      const entry = mainNavigation(page).getByRole("link", {
        name: destination,
        exact: true,
      });
      await expect(entry).toBeVisible();
      await expectWithinViewport(page, entry);
      const box = await entry.boundingBox();
      expect(
        box?.y ?? 0,
        `"${destination}" is above the bottom bar`,
      ).toBeGreaterThanOrEqual(bar?.y ?? 0);
    }
    await expectTapTargets(page, BOTTOM_BAR_ENTRIES);

    const endpoints = mainNavigation(page).getByRole("link", {
      name: "Endpoints",
      exact: true,
    });
    const audit = mainNavigation(page).getByRole("link", {
      name: "Audit",
      exact: true,
    });
    await expect(endpoints).toHaveAttribute("aria-current", "page");
    await expect(audit).not.toHaveAttribute("aria-current", "page");

    // Tapped rather than clicked: this project emulates a touch screen, and a tap
    // is what a thumb sends. The current destination moves with the page.
    await audit.tap();
    await expect(page.getByRole("heading", { name: "Audit" })).toBeVisible();
    await expect(page).toHaveURL(`${SIGNET}/console/t/demo/audit`);
    await expect(audit).toHaveAttribute("aria-current", "page");
    await expect(endpoints).not.toHaveAttribute("aria-current", "page");
  });

  test("holds the client list in its own scrolling region on a phone", async ({
    page,
  }) => {
    await page.goto(`${ENDPOINT}/clients`);
    await expect(page.getByRole("heading", { name: "Clients" })).toBeVisible();

    // One table at every width. A wide one scrolls sideways inside its wrap, so
    // the wrap has to be a region a screen reader can name and a keyboard can
    // reach - otherwise the columns past the edge are reachable only by touch.
    const wrap = page.locator(".mere-table-wrap").filter({
      has: page.getByRole("link", { name: "Stub SMART app" }),
    });
    await expect(wrap).toHaveCount(1);
    await expect(wrap).toHaveAttribute("role", "region");
    await expect(wrap).toHaveAccessibleName(/\S/);
    await expect(wrap).toHaveAttribute("tabindex", "0");
    await expect(wrap.locator("table.mere-table")).toBeVisible();
    await expect(
      wrap.getByRole("link", { name: "Stub SMART app" }),
    ).toBeVisible();
    await expect(
      wrap.getByRole("columnheader", { name: "Grants" }),
    ).toBeAttached();

    await wrap.focus();
    await expect(wrap).toBeFocused();

    // The wrap stays inside the viewport and scrolls rather than clipping, and
    // the page itself does not scroll sideways at all.
    await expectWithinViewport(page, wrap);
    expect(
      await wrap.evaluate(
        (element: Styled) =>
          element.ownerDocument.defaultView.getComputedStyle(element).overflowX,
      ),
    ).toMatch(/^(auto|scroll)$/);
    await expectNoPageOverflow(page);
  });

  test("keeps a signing key's own action operable in its row", async ({
    page,
  }) => {
    // A per-row button rather than a link: the keys list is the only console list
    // whose action is a control rather than a navigation, and a button too small
    // to hit is the failure this asserts against (FR-003, FR-006).
    await page.goto(`${ENDPOINT}/keys`);
    await expect(
      page.getByRole("heading", { name: "Signing keys" }),
    ).toBeVisible();

    const row = page.getByRole("row").filter({ hasText: "active" }).first();
    await expect(row.getByRole("button", { name: "Retire" })).toBeVisible();
    await expectTapTargets(page, CONTROLS);
  });

  test("fits a user's detail page on a phone", async ({ page }) => {
    // Reached by tapping the row's link rather than by address: an end user's
    // identifier is minted by the seed, so there is no URL to write down here.
    await page.goto(USERS);
    await page.getByRole("link", { name: "Dr Casey Clinician" }).click();
    await expect(page.getByLabel("Display name")).toHaveValue(
      "Dr Casey Clinician",
    );
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });

  test("holds a registration request's long values on a phone", async ({
    page,
  }) => {
    // The sweep above measures the page; this measures the values on it, because
    // "the body does not scroll" and "the launch URI is readable" are different
    // claims and a page can satisfy the first by clipping the second (FR-007).
    await page.goto(`${ENDPOINT}/requests`);
    const pending = page
      .locator("section.mere-panel")
      .filter({ hasText: SEED.longRequestName });

    // The contact address, the launch URI and the note: one unbroken word each,
    // and each the width of the page on its own before it was given somewhere to
    // break. Measured on the element, so a failure names the value rather than
    // the document.
    //
    // Found by a label anchored to the start of the pair, rather than by its text
    // anywhere: `getByText` matches a case-insensitive substring, and the note
    // this request carries contains the phrase "launch URI".
    for (const label of [
      /^Contact/,
      /^Launch URI/,
      /^What they said it is for/,
    ]) {
      const value = pending
        .locator("dl > div")
        .filter({ hasText: label })
        .locator("dd");
      await expect(value).toBeVisible();
      await expectWithinViewport(page, value);
    }

    // One chip holding a 158-character redirect URI. `Chips` wraps between chips,
    // which does nothing for a list of one long one - so the chip itself has to
    // break, and this is the assertion that says so.
    const redirectUris = pending
      .locator("dl > div")
      .filter({ hasText: /^Redirect URIs/ })
      .locator("code");
    await expectWithinViewport(page, redirectUris.last());

    // And the decided half of the page, whose only content is a refusal the seed
    // filed: the reviewer's note is a paragraph somebody has to read (FR-012).
    const decided = panelTitled(page, "Decided");
    await expect(decided.getByText(SEED.refusedRequestName)).toBeVisible();
    await expect(decided.getByText("Refused for now")).toBeVisible();
    await expectUsableOnAPhone(page);
  });

  test("fits the passkey dialog on a phone", async ({ page }) => {
    // No test opened this dialog at a mobile viewport, which is why nothing saw
    // that its close button came out 42px wide. It is an overlay rather than a
    // route, so the sweep cannot reach it: it has to be opened. The list is a
    // fixture, so the rows' icon-only remove controls exist to be measured.
    await stubPasskeys(page);

    await page.goto(`${SIGNET}/console/t/demo`);
    await openPasskeyDialog(page);
    await expect(
      page.getByRole("rowheader", { name: "Work laptop" }),
    ).toBeVisible();

    await expectUsableOnAPhone(page);

    // Named individually as well, because the two that were wrong are the two
    // with no text in them, and a sweep that skipped them would still pass.
    await expectTapTargets(
      page,
      "dialog.mere-dialog button[aria-label='Close']",
    );
    await expectTapTargets(page, "dialog.mere-dialog [aria-label^='Remove ']");
  });

  test("fits the tenant list shown for a tenant you do not belong to", async ({
    page,
  }) => {
    // The one console screen the route sweep cannot reach, because it is what a
    // tenant slug that resolves to no membership produces rather than a route
    // anybody navigates to. Its tenant list is also the chooser a member of
    // several tenants lands on, which the stack seeds nobody to be - so this is
    // the only way to measure that list in a browser at all.
    await page.goto(`${SIGNET}/console/t/not-a-tenant`);
    await expect(
      page.getByText("You are not a member of that tenant"),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: /Demo/ })).toBeVisible();
    await expectUsableOnAPhone(page);
  });
});

/**
 * The widths either side of the one breakpoint, which are the widths a
 * discontinuity can hide at.
 *
 * FR-011 asks that the layout be continuous: at every width from 360px up, a page
 * uses either the phone or the desktop arrangement, and there is no width in
 * between at which content is clipped or the body scrolls sideways. Two widths
 * cannot prove "every", but a discontinuity can only be introduced where an
 * arrangement switches, and Mere has one such point: `max-width: 48rem`, which is
 * 768px and inclusive. 768px is therefore the widest phone layout - the bottom
 * bar, with the most room for content it will ever have to share - and 769px the
 * narrowest desktop one, with the side navigation taking a column from the page.
 */
const CONTINUITY_WIDTHS = [768, 769] as const;

/** The last width at which the phone arrangement applies. */
const WIDEST_PHONE = 768;

/**
 * The routes swept at those widths, chosen for what changes shape on them.
 *
 * The audit trail carries the console's widest table - five columns, one of them
 * structured detail - so the narrowest desktop width, with the side navigation
 * beside it, is where it is most likely to push the page out. The client list is
 * the one the mobile sweep asserts scrolls inside its region, so it is the one
 * worth measuring either side of the switch. The endpoint overview has no table
 * at all: it is a detail page with a tab strip and copyable issuer URLs, which
 * keeps the measurement from being made only against lists.
 */
const CONTINUITY_ROUTES = CONSOLE_PAGES.filter((route) =>
  ["the audit trail", "the client list", "the endpoint overview"].includes(
    route.name,
  ),
);

test.describe("console surfaces either side of the breakpoint", () => {
  test.use({ storageState: CONSOLE_STORAGE_STATE });

  for (const route of CONTINUITY_ROUTES) {
    test(`fits ${route.name} at the widths where the layout changes`, async ({
      page,
    }) => {
      for (const width of CONTINUITY_WIDTHS) {
        await page.setViewportSize({ width, height: 780 });
        await page.goto(route.url);
        await expect(
          page.getByRole("heading", { name: route.heading }).first(),
        ).toBeVisible();
        await expectNoPageOverflow(page);

        // And the navigation took the arrangement this width calls for: the
        // full-width bar at the foot up to the breakpoint, a side column past it.
        const navigation = await mainNavigation(page).boundingBox();
        expect(navigation, "the navigation has no box").not.toBeNull();
        if (width <= WIDEST_PHONE) {
          expect(
            navigation?.width ?? 0,
            `the navigation is not a bottom bar at ${String(width)}px`,
          ).toBeGreaterThanOrEqual(width - 1);
        } else {
          expect(
            navigation?.width ?? width,
            `the navigation is not a side column at ${String(width)}px`,
          ).toBeLessThan(width / 2);
        }
      }
    });
  }
});

test.describe("the console sign-in page", () => {
  // Rendered rather than submitted: this costs no sign-in from either limiter,
  // and what is under test is the layout of the form.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("fits a phone", async ({ page }) => {
    await page.goto(`${SIGNET}/console`);
    await expect(page.getByLabel("Email")).toBeVisible();
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });
});

/** The policy editor: rules, builder, diff, version history and simulator. */
const POLICY = `${ENDPOINT}/policy`;

/** The EHR launch simulator. */
const LAUNCH = `${ENDPOINT}/launch`;

/**
 * One of the console's panels, found by the heading it carries.
 *
 * The policy page stacks nine of them on a phone, and almost every label on it -
 * "Add rule", "Simulate", "Values" - appears in more than one. Scoping to the
 * panel is what keeps an assertion about the scope grants from passing because
 * the claims panel happened to satisfy it.
 *
 * @param page - The page the panel is on.
 * @param title - The panel's heading, matched exactly.
 * @returns The panel's `section`.
 */
function panelTitled(page: Page, title: string): Locator {
  return page
    .locator("section.mere-panel")
    .filter({ has: page.getByRole("heading", { name: title, exact: true }) });
}

/**
 * Fails when an element sticks out past the edge of the viewport.
 *
 * The complement of {@link expectNoPageOverflow}: a page can decline to scroll
 * sideways and still clip a code block, because an element wider than its parent
 * with the parent hiding the excess is exactly that. Read on the element itself, so
 * the failure names the container rather than the document.
 *
 * @param page - The page the element is on.
 * @param locator - The element to measure. Must resolve to exactly one node.
 * @throws {Error} When the element has no box, or when its box leaves the viewport.
 */
async function expectWithinViewport(
  page: Page,
  locator: Locator,
): Promise<void> {
  const width = page.viewportSize()?.width ?? 0;
  const box = await locator.boundingBox();
  expect(box, "the element has no box to measure").not.toBeNull();
  expect(
    box?.x ?? -1,
    "the element starts left of the viewport",
  ).toBeGreaterThanOrEqual(0);
  expect(
    (box?.x ?? 0) + (box?.width ?? 0),
    `the element reaches past ${String(width)}px`,
  ).toBeLessThanOrEqual(width);
}

/**
 * Fails unless wide content is held by its own container.
 *
 * Three facts together are what FR-002 asks for, and no two of them are enough. The
 * container fits the viewport; its content does not fit the container; and the
 * container really scrolls, rather than clipping what does not fit. A `pre` with
 * `overflow: hidden` satisfies the first two and loses half the token.
 *
 * @param page - The page the container is on.
 * @param locator - The scrolling container. Must resolve to exactly one node.
 * @throws {Error} When the container leaves the viewport, holds no overflow, or
 *   cannot be scrolled to reach it.
 * @example
 * ```ts
 * await expectScrollsInsideItself(page, panelTitled(page, "Simulate").locator("pre").first());
 * ```
 */
async function expectScrollsInsideItself(
  page: Page,
  locator: Locator,
): Promise<void> {
  await expectWithinViewport(page, locator);

  const extent = await extentOf(locator);
  expect(
    extent.scrollWidth,
    "the container holds no overflow, so this proves nothing",
  ).toBeGreaterThan(extent.clientWidth);

  const reached = await locator.evaluate((element: ScrollState) => {
    element.scrollLeft = element.scrollWidth;
    return element.scrollLeft;
  });
  expect(
    reached,
    "the container clips its content instead of scrolling",
  ).toBeGreaterThan(0);
}

/** How far an element is scrolled sideways, and how far it could be. */
interface ScrollState {
  scrollLeft: number;
  readonly scrollWidth: number;
}

test.describe("dense tools", () => {
  // The administrator session again: every one of these pages is admin-only, and
  // none of it costs an end-user sign-in.
  test.use({ storageState: CONSOLE_STORAGE_STATE });

  test("builds a rule of each kind in the policy editor at 360px", async ({
    page,
  }) => {
    await page.goto(POLICY);
    await expect(page.getByRole("heading", { name: "Policy" })).toBeVisible();
    await expectUsableOnAPhone(page);

    // Every list the builder offers, opened one at a time. A rule added here is
    // held in the editor's own state: nothing reaches the database until "Save and
    // publish", which this spec never presses, so the seeded policy the desktop
    // suite asserts against is left as it was.
    for (const list of [
      "Scope grants",
      "Claims",
      "Scope mappings",
      "Response parameters",
    ]) {
      const panel = panelTitled(page, list);
      await panel.getByRole("button", { name: "Add rule" }).click();
      await expectNoPageOverflow(page);
      await expectTapTargets(page, ENTRY_FIELDS);
    }

    // A grant rule is the richest of the four, and its pattern editor is the one
    // arrangement on the page that is a grid rather than a stack (FR-008: it may
    // collapse to one column, but nothing in it may go missing).
    const grants = panelTitled(page, "Scope grants");
    const added = grants.locator("ol > li").last();
    await expect(added.getByLabel("Context")).toBeVisible();
    await expect(added.getByLabel("Resource type")).toBeVisible();
    await expect(added.getByLabel("Decision")).toBeVisible();
    await expect(added.getByLabel("Narrow instead of refusing")).toBeVisible();
    await expect(added.getByLabel("Only for these grant types")).toBeVisible();
    // The five permission boxes, which are the reason the pattern is not a text
    // field: `.rs` and `.cruds` differ by a box.
    await expect(added.getByRole("checkbox")).toHaveCount(9);

    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });

  test("reorders and removes a policy rule at 360px", async ({ page }) => {
    await page.goto(POLICY);
    const grants = panelTitled(page, "Scope grants");
    const cards = grants.locator("ol > li");
    await expect(cards.first()).toBeVisible();
    const seeded = await cards.count();

    await grants.getByRole("button", { name: "Add rule" }).click();
    await expect(cards).toHaveCount(seeded + 1);

    // Order decides outcomes in this list, so moving a rule is a capability, not a
    // convenience: the new rule is last, and one press puts it second to last. The
    // expanded card following it is what says the move happened rather than a
    // rerender.
    await cards.last().getByRole("button", { name: "Move earlier" }).click();
    await expect(cards.nth(seeded - 1).getByLabel("Decision")).toBeVisible();

    await cards
      .nth(seeded - 1)
      .getByRole("button", { name: "Delete rule" })
      .click();
    await expect(cards).toHaveCount(seeded);
    await expectUsableOnAPhone(page);
  });

  test("edits a claim's value and its variables at 360px", async ({ page }) => {
    await page.goto(POLICY);
    const claims = panelTitled(page, "Claims");
    await claims.getByRole("button", { name: "Add rule" }).click();

    const added = claims.locator("ol > li").last();
    await added.getByLabel("Add a claim").fill("authorities");
    await added.getByRole("button", { name: "Add", exact: true }).click();

    // The value field and the variable inserter beside it: the smallest pair of
    // controls in the console, and the two a thumb is most likely to miss.
    await expect(added.getByLabel("Value for authorities")).toBeVisible();
    await added
      .getByLabel("Insert a variable into authorities")
      .selectOption("scope.resourceTypeSuffix");
    await expect(added.getByLabel("Value for authorities")).toHaveValue(
      "{{ scope.resourceTypeSuffix }}",
    );

    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });

  test("runs the token simulator and holds its output at 360px", async ({
    page,
  }) => {
    await page.goto(POLICY);
    const simulate = panelTitled(page, "Simulate");
    await simulate
      .getByLabel("Requested scopes")
      .fill("patient/Observation.rs");
    await simulate.getByLabel("Patient in context").fill("pat-9");
    await simulate.getByRole("button", { name: "Simulate" }).click();

    await expect(
      page.getByText("pathling:read:Observation").first(),
    ).toBeVisible({ timeout: 20_000 });

    // The decoded claims are the widest thing on the page: an issuer URL inside a
    // JSON string, in a `pre` that must not wrap. It scrolls; the page does not.
    await expectScrollsInsideItself(page, simulate.locator("pre").first());
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });

  test("shows the diff and the version history at 360px", async ({ page }) => {
    await page.goto(POLICY);
    const grants = panelTitled(page, "Scope grants");
    await grants.getByRole("button", { name: "Add rule" }).click();

    // An edit is what makes the save panel show a diff rather than "No changes
    // yet"; the diff is the thing being measured, so it has to exist first.
    const save = panelTitled(page, "Save");
    await expect(save.getByText("added,")).toBeVisible();
    await expectScrollsInsideItself(page, save.locator("pre"));

    // The history is the same table as on a desktop, scrolling inside its own
    // region rather than widening the page, so the publish action stays in the
    // row of the version it belongs to (FR-006).
    const versions = panelTitled(page, "Versions");
    const history = versions.locator(".mere-table-wrap");
    await expect(history.locator("table.mere-table")).toBeVisible();
    await expect(
      history.getByRole("columnheader", { name: "What changed" }),
    ).toBeAttached();
    await expectWithinViewport(page, history);
    await expectUsableOnAPhone(page);
  });

  test("offers the code view at 360px", async ({ page }) => {
    await page.goto(POLICY);
    await page.getByRole("tab", { name: "Code" }).click();

    // The document as text, editable rather than shown: the code view is a
    // capability, and FR-008 forbids dropping it on a phone.
    const editor = page.getByLabel("Policy document");
    await expect(editor).toBeEnabled();
    await expectWithinViewport(page, editor);
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);
  });

  test("mints a launch from the simulator at 360px", async ({ page }) => {
    await page.goto(LAUNCH);
    await expect(
      page.getByRole("heading", { name: "Launch simulator" }),
    ).toBeVisible();
    await expectUsableOnAPhone(page);
    await expectTapTargets(page, ENTRY_FIELDS);

    await page.getByLabel("Patient").fill("pat-9");
    await page.getByLabel("Intent").fill("reconcile-medications");
    await page.getByRole("button", { name: "Mint a launch" }).click();

    // The handle and the URL the EHR would open, both long single words with
    // nothing to break at, both copyable in full (FR-007). These wrap rather
    // than scroll - either is allowed, and wrapping is the better answer for a
    // value somebody is about to read back - so what is asserted is that the
    // whole of it is on screen rather than that it can be scrolled to.
    const minted = panelTitled(page, "Launch");
    await expect(minted.getByText("launch", { exact: true })).toBeVisible();
    await expect(
      minted.getByRole("button", { name: "Copy launch handle" }),
    ).toBeVisible();
    const url = minted.locator("code").last();
    await expect(url).toContainText("launch=");
    await expectWithinViewport(page, url);
    await expectUsableOnAPhone(page);
  });
});
