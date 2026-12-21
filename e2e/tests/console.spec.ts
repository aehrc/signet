/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

import { expect, test } from "@playwright/test";

import { openPasskeyDialog, stubPasskeys } from "../support/console.js";
import { signIn, startLaunch } from "../support/launch.js";
import {
  CONSOLE_STORAGE_STATE,
  SEED,
  SIGNET,
  VIEWER_STORAGE_STATE,
} from "../support/stack.js";
import {
  accessRow,
  addUser,
  giveAccess,
  PATHLING_NAME,
  uniqueUser,
  USERS,
} from "../support/users.js";

import type { Locator, Page } from "@playwright/test";

/** The endpoint's Clients tab. */
const CLIENTS = `${SIGNET}/console/t/demo/e/pathling/clients`;

/** The endpoint's overview, which holds the settings and capability forms. */
const OVERVIEW = `${SIGNET}/console/t/demo/e/pathling`;

/**
 * As much of an element as reading its computed background needs. The package
 * names no DOM library, so the shape the callback relies on is declared here.
 */
interface Painted {
  readonly ownerDocument: {
    readonly defaultView: {
      readonly getComputedStyle: (element: object) => {
        readonly backgroundColor: string;
      };
    };
  };
}

/** A client one of these tests owns for the duration of the test. */
interface TestClient {
  readonly clientId: string;
  readonly name: string;
}

/**
 * Names a client no other test and no earlier run has used.
 *
 * Same reasoning as `uniqueUser`: the seeded clients are what the launch and
 * grant suites authorize as, so a test that edited one would break those from a long
 * way away.
 *
 * @param prefix - What this client is for, so a leftover row explains itself.
 */
function uniqueClient(prefix: string): TestClient {
  const suffix = `${String(Date.now())}-${String(Math.floor(Math.random() * 1e6))}`;
  return { clientId: `${prefix}-${suffix}`, name: `${prefix} ${suffix}` };
}

/**
 * Registers a client through the console's own registration form.
 *
 * @param page - The browser page to drive.
 * @param client - The client to register, from {@link uniqueClient}.
 */
async function createClient(page: Page, client: TestClient): Promise<void> {
  await page.goto(CLIENTS);
  await page.getByRole("button", { name: "Register client" }).click();
  await page.getByLabel("Name").fill(client.name);
  await page.getByLabel("Client identifier").fill(client.clientId);
  await page.getByLabel("Redirect URIs").fill("https://app.test/callback");
  await page.getByRole("button", { name: "Register", exact: true }).click();
  await expect(page.getByRole("link", { name: client.name })).toBeVisible();
}

/** The panel with the given heading, and the form inside it. */
function panelForm(page: Page, heading: string): Locator {
  return page
    .locator("section")
    .filter({ has: page.getByRole("heading", { name: heading, exact: true }) })
    .locator("form");
}

/**
 * Proves a patch form sends nothing when nothing has changed.
 *
 * Three things, because each of them failed differently before there was anything
 * stopping them. Save is disabled and says why, so the operator is not left pressing
 * a button that does nothing. Editing enables it and undoing the edit disables it
 * again, so the state is about what the form holds rather than about the page having
 * been touched. And submitting the form directly - the button reached another way -
 * still sends no request, because the disabled button is a hint and the guard in
 * `PatchForm` is the rule.
 *
 * The assertion is an absent request rather than an absent visible effect: the admin
 * API accepts an empty patch and answers 200, writing an audit event that names no
 * field, so there is nothing on the page to assert against.
 *
 * @param page - The browser page to drive.
 * @param form - The form under test, from {@link panelForm}.
 * @param saveLabel - What that form's save button says.
 * @param edit - Makes a change to the form.
 * @param undo - Puts the form back the way it was.
 */
async function expectsNothingToSave(
  page: Page,
  form: Locator,
  saveLabel: string,
  edit: () => Promise<void>,
  undo: () => Promise<void>,
): Promise<void> {
  const patches: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "PATCH") {
      patches.push(request.url());
    }
  });

  const save = form.getByRole("button", { name: saveLabel });
  await expect(save).toBeDisabled();
  await expect(form.getByText("Nothing has changed.")).toBeVisible();

  await edit();
  await expect(save).toBeEnabled();
  await undo();
  await expect(save).toBeDisabled();

  // `requestSubmit` fires the form's submit handler without going through the
  // button, which is the only way to reach the guard that matters: a disabled button
  // is a hint, and a page that trusted it would still post an empty patch to
  // anything that submitted the form another way.
  // Typed here rather than as `HTMLFormElement`: this package has no DOM library, so
  // the name would resolve to nothing and the call would be unchecked.
  await form.evaluate((element: { readonly requestSubmit: () => void }) => {
    element.requestSubmit();
  });
  // Long enough for a request to have left, given the assertions above have already
  // settled the form's state. There is no event to await: the point is the absence.
  await page.waitForTimeout(1000);

  expect(patches).toEqual([]);
}

/**
 * The console, in a browser.
 *
 * Three things are worth driving through the real UI rather than the API beneath
 * it: that an operator can reach an endpoint at all, that the policy simulator
 * answers with a decoded token, and that what the launch suite did is visible in
 * the audit trail afterwards. Each of those spans pages, queries and navigations
 * that unit tests cannot.
 *
 * The session comes from `auth.setup.ts`, which signs in once for the whole
 * suite. The sign-in *refusal* gets its own block, with no stored session.
 *
 * The sign-in budget: end-user sign-ins are rate limited to ten a minute per
 * address, and the whole suite runs from one address inside a single window. This
 * file spends one of them - the launch that proves a console-set password is real,
 * which is the only way to prove it - alongside three in `grants.spec.ts` and four
 * in `launch.spec.ts`, leaving two for retries. The console sign-ins below are
 * administrator sign-ins, on a different limiter, and do not come out of it.
 */

test.describe("an authenticated operator", () => {
  test.use({ storageState: CONSOLE_STORAGE_STATE });

  test("opens the endpoint from the tenant's list", async ({ page }) => {
    await page.goto(`${SIGNET}/console`);
    await page.getByRole("link", { name: "pathling" }).click();

    // The overview shows the issuer, which is the value an operator copies into
    // their FHIR server's configuration.
    await expect(
      page.getByText(`${SIGNET}/t/demo/e/pathling`).first(),
    ).toBeVisible();
  });

  test("fits the passkey table in its dialog without scrolling sideways", async ({
    page,
  }) => {
    // The remove buttons' tooltips are laid out while hidden, and a tooltip centred
    // on a button in the last column reaches past the table's edge. Inside the
    // table's scrolling wrap that is enough to make a table that fits scroll
    // sideways, into empty space.
    await stubPasskeys(page);
    await page.goto(`${SIGNET}/console/t/demo`);
    await openPasskeyDialog(page);
    const wrap = page.getByRole("region", { name: "Passkeys" });
    await expect(wrap).toBeVisible();

    // Typed by hand: this package names no DOM library.
    const overflow = await wrap.evaluate(
      (element: { scrollWidth: number; clientWidth: number }) =>
        element.scrollWidth - element.clientWidth,
    );
    expect(overflow, "the passkey table scrolls sideways").toBe(0);
  });

  test("simulates a token without issuing one", async ({ page }) => {
    await page.goto(`${SIGNET}/console/t/demo/e/pathling/policy`);

    await page.getByLabel("Requested scopes").fill("patient/Observation.rs");
    await page.getByLabel("Patient in context").fill("pat-9");
    await page.getByRole("button", { name: /simulate/i }).click();

    // The Pathling translation, shown before anything is published: this is what
    // makes an undocumented resource server matchable by inspection.
    await expect(
      page.getByText("pathling:read:Observation").first(),
    ).toBeVisible({ timeout: 20_000 });
  });

  test("offers each endpoint only the presets of its own kind", async ({
    page,
  }) => {
    /** The preset picker on an endpoint's policy page. */
    const presetsOn = async (slug: string): Promise<Locator> => {
      await page.goto(`${SIGNET}/console/t/demo/e/${slug}/policy`);
      return page.locator("section").filter({
        has: page.getByRole("heading", { name: "Start from a preset" }),
      });
    };

    // A SMART endpoint is offered the SMART presets and not the OAuth baseline,
    // whose rules would be refused there.
    const smart = await presetsOn("pathling");
    await expect(
      smart.getByText("SMART baseline", { exact: true }),
    ).toBeVisible();
    await expect(smart.getByText("Pathling", { exact: true })).toBeVisible();
    await expect(
      smart.getByText("OAuth / OpenID Connect baseline", { exact: true }),
    ).toHaveCount(0);

    // And the reverse on an OAuth endpoint.
    const oauth = await presetsOn("notes");
    await expect(
      oauth.getByText("OAuth / OpenID Connect baseline", { exact: true }),
    ).toBeVisible();
    await expect(
      oauth.getByText("SMART baseline", { exact: true }),
    ).toHaveCount(0);
  });

  test("edits a user from their detail page", async ({ page }) => {
    const user = uniqueUser("edit-target");
    await addUser(page, user);
    const renamed = `${user.displayName} renamed`;

    // The rows carry no action buttons: the name is a link, and the actions live
    // with the detail that explains them (FR-007). A new account has access to no
    // endpoint, and the list says so.
    await page.goto(USERS);
    const row = page.getByRole("row").filter({ hasText: user.username });
    await expect(row.getByRole("button", { name: "Disable" })).toHaveCount(0);
    await expect(row.getByRole("button", { name: "Delete" })).toHaveCount(0);
    await expect(row.getByText("none")).toBeVisible();

    await page.getByRole("link", { name: user.displayName }).click();

    // The summary states what cannot be edited, and the form pre-fills what can.
    await expect(page.getByText(user.username).first()).toBeVisible();
    const form = panelForm(page, "Edit");
    await expect(form.getByLabel("Display name")).toHaveValue(user.displayName);

    await form.getByLabel("Display name").fill(renamed);
    await form.getByLabel("Roles").fill("clinician\nresearcher");
    await form.getByRole("button", { name: "Save" }).click();

    // Every operation reports its outcome; silence would not be an answer.
    await expect(page.getByText("User saved.")).toBeVisible();

    // The fhirUser reference is set on the account's access to one endpoint, not
    // on the account, so it is offered only once access has been given.
    const pathling = accessRow(page, PATHLING_NAME);
    await expect(pathling.getByLabel("fhirUser reference")).toHaveCount(0);
    await giveAccess(page, PATHLING_NAME);
    await pathling.getByLabel("fhirUser reference").fill("Practitioner/e2e-1");
    await pathling.getByRole("button", { name: "Save" }).click();
    await expect(
      pathling.getByText(`Saved for ${PATHLING_NAME}.`),
    ).toBeVisible();

    await page.goto(USERS);
    await expect(page.getByRole("link", { name: renamed })).toBeVisible();
    // The username is what consents and the audit trail name them by, and no edit
    // may change it (FR-008).
    await expect(page.getByText(user.username).first()).toBeVisible();
    // And the list names the endpoint the account can now sign in at.
    await expect(
      page
        .getByRole("row")
        .filter({ hasText: user.username })
        .getByText(PATHLING_NAME, { exact: true }),
    ).toBeVisible();
  });

  test("sends nothing when Save is pressed with nothing changed", async ({
    page,
  }) => {
    const user = uniqueUser("unchanged-target");
    await addUser(page, user);

    const name = panelForm(page, "Edit").getByLabel("Display name");
    await expect(name).toHaveValue(user.displayName);

    // FR-009.
    await expectsNothingToSave(
      page,
      panelForm(page, "Edit"),
      "Save",
      async () => {
        await name.fill("Something Else");
      },
      async () => {
        await name.fill(user.displayName);
      },
    );
  });

  test("sends nothing when a client's Save is pressed with nothing changed", async ({
    page,
  }) => {
    // The client detail page had the same flaw the user detail page did: the patch
    // was built on submit and sent whatever it came to, including nothing.
    const client = uniqueClient("unchanged-client");
    await createClient(page, client);

    await page.getByRole("link", { name: client.name }).click();
    const form = panelForm(page, "Edit");
    await expect(form.getByLabel("Name")).toHaveValue(client.name);

    const name = form.getByLabel("Name");
    await expectsNothingToSave(
      page,
      form,
      "Save",
      async () => {
        await name.fill("Something Else");
      },
      async () => {
        await name.fill(client.name);
      },
    );

    // The positive control, on a client this test owns: a real edit still saves, so
    // the assertion above is about the empty patch and not about a form that cannot
    // save at all.
    await name.fill(`${client.name} renamed`);
    await form.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("Client saved.")).toBeVisible();
  });

  test("sends nothing when endpoint settings are saved unchanged", async ({
    page,
  }) => {
    // Read-only by construction: this test never saves, so it cannot disturb the
    // endpoint the launch and grant suites run against.
    await page.goto(OVERVIEW);
    const form = panelForm(page, "Settings");
    const name = form.getByLabel("Name");
    await expect(name).toHaveValue(/.+/);
    const loaded = (await name.inputValue()) ?? "";

    await expectsNothingToSave(
      page,
      form,
      "Save settings",
      async () => {
        await name.fill(`${loaded} edited`);
      },
      async () => {
        await name.fill(loaded);
      },
    );
  });

  test("refuses a lifetime it cannot send rather than dropping it", async ({
    page,
  }) => {
    // Also read-only. A lifetime that is not a positive integer is left out of the
    // patch, so without a message the form would report "Nothing has changed." to
    // somebody who had just typed something - and would save an edit to another
    // field while quietly discarding this one.
    await page.goto(OVERVIEW);
    const form = panelForm(page, "Settings");
    const name = form.getByLabel("Name");
    const lifetime = form.getByLabel("Access token lifetime (seconds)");
    await expect(lifetime).toHaveValue(/\d+/);
    const loadedName = await name.inputValue();

    await lifetime.fill("not a number");
    await expect(
      form.getByText("Enter a whole number of seconds greater than zero."),
    ).toBeVisible();
    await expect(
      form.getByText("Fix the fields marked above before saving."),
    ).toBeVisible();
    await expect(
      form.getByRole("button", { name: "Save settings" }),
    ).toBeDisabled();

    // And it blocks the whole save, not only its own field: a form that saved
    // around it would write the new name and drop the lifetime without saying so.
    await name.fill(`${loadedName} edited`);
    await expect(
      form.getByRole("button", { name: "Save settings" }),
    ).toBeDisabled();

    // Putting a usable value back releases it.
    await lifetime.fill("900");
    await expect(
      form.getByRole("button", { name: "Save settings" }),
    ).toBeEnabled();
  });

  test("shows the endpoint's login message on its sign-in page", async ({
    page,
  }) => {
    // Unique per run, so the assertion cannot be satisfied by a message an earlier
    // run left behind.
    const address = `accounts-${String(Date.now())}@example.org`;
    const message = `Contact ${address} if you want an account.`;
    const form = panelForm(page, "Settings");
    const field = form.getByLabel("Sign-in page message");

    /** Saves the message field through the console, as an operator would. */
    async function saveMessage(text: string): Promise<void> {
      await page.goto(OVERVIEW);
      await field.fill(text);
      await form.getByRole("button", { name: "Save settings" }).click();
      await expect(page.getByText("Settings saved.")).toBeVisible();
    }

    await saveMessage(message);
    try {
      await startLaunch(page);
      await expect(
        page.getByRole("heading", { name: "Sign in" }),
      ).toBeVisible();
      await expect(
        page.getByRole("link", { name: address, exact: true }),
      ).toHaveAttribute("href", `mailto:${address}`);
    } finally {
      // The launch and grant suites sign in on this endpoint, so the message is
      // removed again whether or not the assertions held.
      await saveMessage("");
    }
  });

  test("sends nothing when endpoint capabilities are saved unchanged", async ({
    page,
  }) => {
    // Also read-only. A capability flag is a published conformance claim, so a test
    // that saved one would change what this endpoint advertises to every other suite.
    await page.goto(OVERVIEW);
    const form = panelForm(page, "Capabilities");
    const flag = form.getByLabel("POST to /authorize");
    await expect(flag).toBeVisible();
    const wasSet = await flag.isChecked();

    await expectsNothingToSave(
      page,
      form,
      "Save capabilities",
      async () => {
        await flag.setChecked(!wasSet);
      },
      async () => {
        await flag.setChecked(wasSet);
      },
    );
  });

  test("clears a fhirUser reference rather than storing an empty one", async ({
    page,
  }) => {
    const user = uniqueUser("clear-target");
    await addUser(page, user);
    await giveAccess(page, PATHLING_NAME);

    const pathling = accessRow(page, PATHLING_NAME);
    const saved = pathling.getByText(`Saved for ${PATHLING_NAME}.`);
    await pathling.getByLabel("fhirUser reference").fill("Practitioner/e2e-2");
    await pathling.getByRole("button", { name: "Save" }).click();
    await expect(saved).toBeVisible();

    await pathling.getByLabel("fhirUser reference").fill("");
    await pathling.getByRole("button", { name: "Save" }).click();
    await expect(saved).toBeVisible();

    // Reloaded rather than asserted against the form's own state: the point is what
    // the server stored, which is a cleared reference and not an empty string.
    await page.reload();
    await expect(pathling.getByLabel("fhirUser reference")).toHaveValue("");
  });

  test("withdraws access to an endpoint after saying what it costs", async ({
    page,
  }) => {
    const user = uniqueUser("withdraw-target");
    await addUser(page, user);
    await giveAccess(page, PATHLING_NAME);
    const pathling = accessRow(page, PATHLING_NAME);

    // Dismissed first: a withdrawal nobody confirmed must change nothing.
    page.once("dialog", (dialog) => void dialog.dismiss());
    await pathling.getByRole("button", { name: "Withdraw access" }).click();
    await expect(
      pathling.getByRole("button", { name: "Withdraw access" }),
    ).toBeVisible();
    await expect(pathling.getByText("no access")).toHaveCount(0);

    // The confirmation has to say what is lost, so it is asserted rather than
    // merely accepted.
    const confirmations: string[] = [];
    page.once("dialog", (dialog) => {
      confirmations.push(dialog.message());
      void dialog.accept();
    });
    await pathling.getByRole("button", { name: "Withdraw access" }).click();

    await expect(
      pathling.getByText(`Access to ${PATHLING_NAME} withdrawn.`, {
        exact: false,
      }),
    ).toBeVisible();
    await expect(pathling.getByText("no access")).toBeVisible();
    await expect(
      pathling.getByRole("button", { name: "Give access" }),
    ).toBeVisible();
    expect(confirmations[0]).toContain("consents and sessions");
    expect(confirmations[0]).toContain("refresh tokens");
  });

  test("sets a password the user can then sign in with", async ({ page }) => {
    const user = uniqueUser("password-target");
    await addUser(page, user);
    // Without access to the endpoint the launch runs on, no password would get in.
    await giveAccess(page, PATHLING_NAME);

    await page.getByLabel("New password").fill("the-second-password");
    await page.getByRole("button", { name: "Set password" }).click();

    await expect(page.getByText("Password set.")).toBeVisible();
    // Cleared, so the value is not left sitting in the DOM of a page an operator
    // may walk away from.
    await expect(page.getByLabel("New password")).toHaveValue("");

    // The proof is a sign-in, not the confirmation message. Signet's sign-in page
    // only exists inside an authorization request, so this drives a real launch.
    // It spends one of the suite's end-user sign-ins; see the header's budget note.
    await startLaunch(page);
    await signIn(page, {
      username: user.username,
      password: "the-second-password",
    });

    // Reaching the next step of the launch is what says the credential was
    // accepted; a refusal would leave the page on its sign-in form.
    await expect(
      page.getByRole("heading", { name: "Choose a record" }),
    ).toBeVisible();
  });

  test("offers a persona no password form", async ({ page }) => {
    const user = uniqueUser("persona-target");
    await addUser(page, user, "persona");

    // A persona has no password by definition, so the console never offers the
    // operation the API would refuse.
    await expect(page.getByLabel("New password")).toHaveCount(0);
    await expect(page.getByText("Password", { exact: true })).toHaveCount(0);
    // Everything else is the same page.
    await expect(page.getByLabel("Display name")).toHaveValue(user.displayName);
  });

  test("disables and re-enables a user from their detail page", async ({
    page,
  }) => {
    const user = uniqueUser("state-target");
    await addUser(page, user);

    await expect(page.getByRole("button", { name: "Disable" })).toBeVisible();

    await page.getByRole("button", { name: "Disable" }).click();
    // The control flipping is the page's own report of the state it just changed;
    // the summary row is the same fact read back off the server's answer.
    await expect(page.getByRole("button", { name: "Enable" })).toBeVisible();
    await expect(page.getByText(/^Disabled /)).toBeVisible();

    await page.getByRole("button", { name: "Enable" }).click();
    await expect(page.getByRole("button", { name: "Disable" })).toBeVisible();
    await expect(page.getByText("Enabled", { exact: true })).toBeVisible();
  });

  test("deletes a user and returns to the users table", async ({ page }) => {
    const user = uniqueUser("delete-target");
    await addUser(page, user);

    // The confirmation has to say what is lost and what the alternative is, so it
    // is asserted rather than merely accepted.
    const confirmations: string[] = [];
    page.on("dialog", (dialog) => {
      confirmations.push(dialog.message());
      void dialog.accept();
    });

    await page.getByRole("button", { name: "Delete user" }).click();

    await expect(page).toHaveURL(USERS);
    await expect(
      page.getByRole("link", { name: user.displayName }),
    ).toHaveCount(0);
    expect(confirmations[0]).toContain("consents and tokens");
    expect(confirmations[0]).toContain("Disabling");
  });

  test("shows the launches the other suite performed", async ({ page }) => {
    // Filtered rather than read off the top of the trail. The first page holds the
    // most recent events, and the rest of this file writes enough of them - a user
    // created, edited, disabled and deleted per test - to push a launch that
    // happened seconds earlier off it. Filtering is also what an operator would do.
    //
    // Retried around a reload because the launches this asserts on are performed by
    // another spec file, on another worker: arriving first is a matter of timing,
    // and the query does not poll on its own.
    await expect(async () => {
      await page.goto(`${SIGNET}/console/t/demo/audit`);
      await page.getByLabel("Actions").fill("token.issued");

      // The trail is the record an operator answers questions from, so a launch
      // that happened and left nothing behind would be worse than one that failed.
      await expect(page.getByText("token.issued").first()).toBeVisible({
        timeout: 5000,
      });
    }).toPass({ timeout: 60_000 });
  });

  test("clears the audit filters and returns focus to the first one", async ({
    page,
  }) => {
    await page.goto(`${SIGNET}/console/t/demo/audit`);
    const filters = page.getByRole("search", { name: "Filter audit events" });
    const clear = filters.getByRole("button", { name: "Clear filters" });
    await expect(clear).toHaveCount(0);

    // A date nothing can have happened since, so the table empties and the empty
    // state offers its own way out.
    await filters.getByLabel("Actions").fill("token.issued");
    await filters.getByLabel("Since").fill("2099-01-01");
    await expect(page.getByText("No events match")).toBeVisible();
    await expect(clear).toBeVisible();

    await page
      .getByRole("main")
      .locator(".mere-empty")
      .getByRole("button", { name: "Clear filters" })
      .click();

    await expect(filters.getByLabel("Actions")).toHaveValue("");
    await expect(filters.getByLabel("Since")).toHaveValue("");
    await expect(clear).toHaveCount(0);
    await expect(page.getByText("No events match")).toHaveCount(0);
    // The button that had focus is gone, so focus moves rather than being lost.
    await expect(filters.getByLabel("Endpoint")).toBeFocused();
  });

  test("puts the tenant's logo on its sign-in page, and takes it off again", async ({
    page,
  }) => {
    const settings = `${SIGNET}/console/t/demo/settings`;
    const logo = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg" width="160" height="40"><rect width="160" height="40" fill="#0b6e4f"/></svg>',
    );

    await page.goto(settings);
    await page.locator("#logo-light").setInputFiles({
      name: "logo.svg",
      mimeType: "image/svg+xml",
      buffer: logo,
    });
    await expect(page.getByText("Logo uploaded.")).toBeVisible();
    // The console's top bar names the tenant in text and carries no logo: at its
    // height a logo is too small to read, and it repeats the name beside it.
    await expect(page.getByRole("banner").getByRole("img")).toHaveCount(0);

    // Reached the way an end user reaches it: an app sending them to /authorize.
    try {
      await startLaunch(page);
      await expect(
        page.getByRole("heading", { name: "Sign in" }),
      ).toBeVisible();
      const mark = page.getByRole("img", { name: "Demo Hospital" });
      await expect(mark).toBeVisible();
      // Loaded and decoded, rather than a broken image carrying the right alt text.
      expect(
        await mark.evaluate(
          (image: { readonly naturalWidth: number }) => image.naturalWidth,
        ),
      ).toBeGreaterThan(0);
      await expect(page).toHaveTitle("Demo Hospital");
      await expect(page.getByText("Signet", { exact: true })).toHaveCount(0);
    } finally {
      // The tenant is shared with every other spec, so it is left as it was found.
      page.once("dialog", (dialog) => void dialog.accept());
      await page.goto(settings);
      await page.getByRole("button", { name: "Remove" }).first().click();
      await expect(page.getByText("Logo removed.")).toBeVisible();
    }

    await startLaunch(page);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await expect(page.getByText("Signet", { exact: true })).toBeVisible();
    await expect(page).toHaveTitle("Signet");
  });

  test("draws each logo preview in its own scheme, whatever the operator's", async ({
    page,
  }) => {
    // Run against the built stylesheet, which is where it once failed: the minifier
    // rewrote light-dark() into custom properties settled once at the root, so a
    // preview that set its own colour scheme was still drawn in the page's.
    const settings = `${SIGNET}/console/t/demo/settings`;
    const previews = page.locator("figure");
    // The page's own canvas in one scheme: what that scheme's preview is drawn on.
    const canvasIn = async (colorScheme: "light" | "dark") => {
      await page.emulateMedia({ colorScheme });
      await page.goto(settings);
      return await page
        .locator("body")
        .evaluate(
          (body: Painted) =>
            body.ownerDocument.defaultView.getComputedStyle(body)
              .backgroundColor,
        );
    };
    const light = await canvasIn("light");
    const dark = await canvasIn("dark");
    // The comparison below is meaningless if the two schemes share a canvas.
    expect(light).not.toBe(dark);

    for (const colorScheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme });
      await page.goto(settings);
      await expect(previews.filter({ hasText: "Light scheme" })).toHaveCSS(
        "background-color",
        light,
      );
      await expect(previews.filter({ hasText: "Dark scheme" })).toHaveCSS(
        "background-color",
        dark,
      );
    }
  });
});

test.describe("a viewer-role operator", () => {
  test.use({ storageState: VIEWER_STORAGE_STATE });

  test("reads a user's detail page and is offered no write", async ({
    page,
  }) => {
    // The seeded clinician, read-only: this block writes nothing, so using a
    // shared fixture cannot disturb the suites that launch as them.
    await page.goto(USERS);
    await page.getByRole("link", { name: "Dr Casey Clinician" }).click();

    // Everything is visible, including the fhirUser reference the account has on
    // the endpoint it was given access to.
    const pathling = accessRow(page, PATHLING_NAME);
    await expect(page.getByLabel("Display name")).toHaveValue(
      "Dr Casey Clinician",
    );
    await expect(pathling.getByLabel("fhirUser reference")).toHaveValue(
      "Practitioner/clinician-1",
    );

    // And nothing is editable. Both directions of FR-010: the inputs are disabled,
    // and the controls that write are absent rather than present-and-failing.
    await expect(page.getByLabel("Display name")).toBeDisabled();
    await expect(pathling.getByLabel("fhirUser reference")).toBeDisabled();
    await expect(page.getByLabel("Roles")).toBeDisabled();
    await expect(page.getByLabel("Patients")).toBeDisabled();
    await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0);
    await expect(page.getByLabel("New password")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Disable" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Delete user" })).toHaveCount(
      0,
    );
    await expect(
      page.getByRole("button", { name: /^(Give|Withdraw) access$/ }),
    ).toHaveCount(0);
  });

  test("reads a client's detail page and is offered no write", async ({
    page,
  }) => {
    // The seeded stub app, read-only for the same reason as the clinician above.
    await page.goto(CLIENTS);
    await page.getByRole("link", { name: "Stub SMART app" }).click();

    const form = panelForm(page, "Edit");
    await expect(form.getByLabel("Name")).toHaveValue("Stub SMART app");

    // Every input, not merely the first: the status select and the two list fields
    // were editable in a form this role cannot submit.
    await expect(form.getByLabel("Name")).toBeDisabled();
    await expect(form.getByLabel("Status")).toBeDisabled();
    await expect(form.getByLabel("Redirect URIs")).toBeDisabled();
    await expect(form.getByLabel("Allowed scopes")).toBeDisabled();

    // And the controls that write are absent rather than present-and-failing.
    await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Rotate secret" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Delete client" }),
    ).toHaveCount(0);
  });
});

test.describe("a caller with no session", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("is offered the sign-in page rather than the console", async ({
    page,
  }) => {
    await page.goto(`${SIGNET}/console/t/demo/e/pathling`);
    await expect(page.getByLabel("Email")).toBeVisible();
  });

  test("is refused a wrong password with the same message either way", async ({
    page,
  }) => {
    await page.goto(`${SIGNET}/console`);
    await page.getByLabel("Email").fill(SEED.adminEmail);
    await page.getByLabel("Password").fill("not the password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();

    const alert = page.getByRole("alert");
    await expect(alert).toBeVisible();
    const wrongPassword = (await alert.textContent()) ?? "";

    await page.getByLabel("Email").fill("nobody@example.org");
    await page.getByLabel("Password").fill("not the password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    // The same words for an address that exists and one that does not. The
    // console must not be a way to find out who has an account.
    await expect(page.getByRole("alert")).toHaveText(wrongPassword);
  });
});
