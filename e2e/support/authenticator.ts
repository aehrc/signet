/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Chromium's virtual WebAuthn authenticator, for the passkey journeys.
 *
 * Shared by the console's passkey suite and the end user's, which need the same
 * authenticator: what a platform authenticator with a fingerprint reader is.
 *
 * Author: John Grimes
 */

import type { CDPSession, Page } from "@playwright/test";

/**
 * Attaches a virtual authenticator to the page.
 *
 * Internal transport, user-verifying and resident-key capable, which is what a
 * platform authenticator with a fingerprint reader is - the configuration the server
 * demands in its options and the one a person would actually use.
 *
 * `automaticPresenceSimulation` makes the authenticator answer the prompt itself; a
 * headless browser has nobody to press the button.
 *
 * Attach one per test: a credential created in one test would otherwise be offered in
 * the next, and the tests would stop being independent.
 *
 * @param page - The page whose browser context should hold the authenticator.
 * @returns The CDP session, so the test can detach it afterwards.
 */
export async function attachAuthenticator(page: Page): Promise<CDPSession> {
  const session = await page.context().newCDPSession(page);
  await session.send("WebAuthn.enable");
  await session.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return session;
}
