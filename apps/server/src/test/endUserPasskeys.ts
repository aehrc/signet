/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Driving end users' passkey ceremonies from a suite.
 *
 * The management page's requests, an account to make them as, and a registration
 * walked from start to finish with a software authenticator. The suites that use
 * these assert on what the server did with the ceremony, so the ceremony itself is
 * written once.
 *
 * Author: John Grimes
 */

import {
  createEndUser,
  grantEndpointAccess,
  hashPassword,
  withTenantScope,
} from "@signet/db";

import { adminRequest } from "./adminApi.js";
import { issuerPath } from "./flows.js";
import { TEST_PASSWORD, TEST_PUBLIC_URL } from "./harness.js";
import { createVirtualAuthenticator } from "./virtualAuthenticator.js";

import type { TestStack } from "./harness.js";
import type { VirtualAuthenticator } from "./virtualAuthenticator.js";
import type { EndUser } from "@signet/db";
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/server";

/** What a management request should carry. */
export interface ManageRequestOptions {
  /** The session cookie, as `name=value`. */
  readonly cookie?: string;
  /** Serialised as JSON. Omit for a request with no body. */
  readonly body?: unknown;
}

/**
 * Makes a request under the stack's issuer, as the management page does.
 *
 * @param stack - The stack, or a view of it aimed at another endpoint.
 * @param method - The HTTP method.
 * @param path - The path below the issuer, such as `/manage/account`.
 * @param options - The cookie and the body.
 * @returns The raw response.
 */
export async function manageRequest(
  stack: TestStack,
  method: string,
  path: string,
  options: ManageRequestOptions = {},
): Promise<Response> {
  return await adminRequest(stack, method, `${issuerPath(stack)}${path}`, {
    ...(options.cookie === undefined
      ? {}
      : { credential: { cookie: options.cookie } }),
    ...(options.body === undefined ? {} : { body: options.body }),
  });
}

/**
 * Reads the session cookie a response set, as `name=value`.
 *
 * @throws {Error} When the response did not succeed or set no cookie, with the body.
 */
export async function sessionCookieFrom(response: Response): Promise<string> {
  const cookie = response.headers.get("set-cookie");
  if (response.status !== 200 || cookie === null) {
    throw new Error(
      `expected a session, got ${String(response.status)}: ${await response.text()}`,
    );
  }
  return cookie.split(";", 1)[0] ?? "";
}

/**
 * Signs in to the management page with a password and returns the cookie.
 *
 * @param stack - The stack, or a view of it aimed at another endpoint.
 * @param username - The account's username.
 * @param password - Its password. Defaults to {@link TEST_PASSWORD}.
 */
export async function manageSignIn(
  stack: TestStack,
  username: string,
  password = TEST_PASSWORD,
): Promise<string> {
  return await sessionCookieFrom(
    await manageRequest(stack, "POST", "/manage/session", {
      body: { username, password },
    }),
  );
}

/** How a fresh account should be made. */
export interface NewEndUserOptions {
  /** Give it access to the stack's endpoint. Defaults to true. */
  readonly access?: boolean;
  /** Its password, or null for none. Defaults to {@link TEST_PASSWORD}. */
  readonly password?: string | null;
}

/** A sequence, so usernames never collide within a run. */
let sequence = 0;

/**
 * Creates an account of the stack's tenant that no other test has touched.
 *
 * Passkey tests mostly need an account of their own: ten registrations on a shared
 * one would fill it for every test that came after.
 *
 * @param stack - The stack whose tenant, and endpoint, the account belongs to.
 * @param options - Whether it has access, and its password.
 */
export async function newEndUser(
  stack: TestStack,
  options: NewEndUserOptions = {},
): Promise<EndUser> {
  sequence += 1;
  const password =
    options.password === undefined ? TEST_PASSWORD : options.password;
  const passwordHash = password === null ? null : await hashPassword(password);
  const user = await withTenantScope(
    stack.context.db,
    stack.tenantScope,
    (bound) =>
      createEndUser(bound, {
        username: `passkey-${Date.now().toString(36)}-${String(sequence)}`,
        displayName: "Passkey Person",
        passwordHash,
      }),
  );
  if (options.access ?? true) {
    await withTenantScope(stack.context.db, stack.scope, (bound) =>
      grantEndpointAccess(bound, user.id),
    );
  }
  return user;
}

/** A registration, and the authenticator that holds the credential. */
export interface RegisteredEndUserPasskey {
  readonly authenticator: VirtualAuthenticator;
  readonly response: Response;
}

/**
 * Registers a passkey from a fresh authenticator, start to finish.
 *
 * @param stack - The stack, or a view of it aimed at another endpoint.
 * @param cookie - The management session to register under.
 * @param options - The name to give it, and where its counter starts.
 * @param options.name - The name, or null to have one chosen.
 * @param options.counter - The authenticator's starting counter.
 * @returns The authenticator and the registration's response.
 * @throws {Error} When the options request is refused.
 */
export async function registerEndUserPasskey(
  stack: TestStack,
  cookie: string,
  options: { readonly name?: string | null; readonly counter?: number } = {},
): Promise<RegisteredEndUserPasskey> {
  const creation = await registrationOptionsFor(stack, cookie);
  const authenticator = await createVirtualAuthenticator({
    origin: TEST_PUBLIC_URL,
    ...(options.counter === undefined ? {} : { counter: options.counter }),
  });
  const response = await manageRequest(stack, "POST", "/manage/passkeys", {
    cookie,
    body: {
      name: options.name ?? null,
      response: await authenticator.register(creation),
    },
  });
  return { authenticator, response };
}

/**
 * Asks for registration options with the correct password.
 *
 * @throws {Error} When they are refused, with the body.
 */
export async function registrationOptionsFor(
  stack: TestStack,
  cookie: string,
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return await jsonOrThrow<PublicKeyCredentialCreationOptionsJSON>(
    await manageRequest(stack, "POST", "/manage/passkeys/options", {
      cookie,
      body: { password: TEST_PASSWORD },
    }),
  );
}

/**
 * Asks for unauthenticated sign-in options.
 *
 * @throws {Error} When they are refused, with the body.
 */
export async function signInOptionsFor(
  stack: TestStack,
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return await jsonOrThrow<PublicKeyCredentialRequestOptionsJSON>(
    await manageRequest(stack, "POST", "/passkey/options"),
  );
}

/**
 * Parses a successful response.
 *
 * @throws {Error} When the status is not 2xx, with the body.
 */
async function jsonOrThrow<T>(response: Response): Promise<T> {
  if (!response.ok) {
    throw new Error(
      `expected success, got ${String(response.status)}: ${await response.text()}`,
    );
  }
  return (await response.json()) as T;
}
