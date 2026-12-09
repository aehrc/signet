/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A client's default scopes: what it is taken to have asked for when it sends no
 * `scope` parameter.
 *
 * RFC 6749 §3.3 lets an authorization server either refuse a request that omits
 * `scope` or process it "using a pre-defined default value". Signet refuses unless
 * an operator has given the client defaults, and then substitutes them before
 * anything else reads the request, so they are held to the allowlist, the policy
 * and consent exactly as a requested scope is. A request that names its scopes
 * gets those and nothing from the defaults.
 *
 * Only an OAuth / OpenID Connect endpoint's clients may have defaults. SMART App
 * Launch requires an app to request its scopes.
 *
 * Author: John Grimes
 */

import type { EndpointKind } from "../endpointKind.js";

/** The scope string a request is to be read with, and where it came from. */
export interface ResolvedScopeParameter {
  /** Space-delimited scopes, as a `scope` parameter carries them. */
  readonly scope: string;
  /** True when the request sent no scope and the client's defaults were used. */
  readonly defaulted: boolean;
}

/** One problem with a client's default scopes, addressed by field. */
export interface DefaultScopeIssue {
  readonly path: string;
  readonly message: string;
}

/**
 * Decides which scopes a request asks for, given the client's defaults.
 *
 * An absent, empty or whitespace-only `scope` is a request that names none.
 *
 * @param raw - The request's `scope` parameter, if it sent one.
 * @param defaultScopes - The client's default scopes; empty when it has none.
 * @returns The scope string to read, or undefined when the request named no scope
 *   and the client has no defaults - which the caller refuses with
 *   `invalid_scope`.
 * @example
 * resolveScopeParameter(undefined, ["notes:read"]);
 * // { scope: "notes:read", defaulted: true }
 * resolveScopeParameter("openid", ["notes:read"]);
 * // { scope: "openid", defaulted: false }
 */
export function resolveScopeParameter(
  raw: string | undefined,
  defaultScopes: readonly string[],
): ResolvedScopeParameter | undefined {
  if (raw !== undefined && raw.trim().length > 0) {
    return { scope: raw, defaulted: false };
  }
  if (defaultScopes.length === 0) {
    return undefined;
  }
  return { scope: defaultScopes.join(" "), defaulted: true };
}

/**
 * Finds what is wrong with a client's default scopes.
 *
 * On a SMART endpoint any default is refused. On an OAuth endpoint every default
 * must appear in the allowlist, compared as an exact string because scopes there
 * are opaque. A default outside it would make every request that relies on it
 * fail, so it is refused when saved rather than at the first token request.
 *
 * @param kind - The endpoint's kind.
 * @param allowedScopes - The client's allowlist, as it will be after the write.
 * @param defaultScopes - The client's defaults, as they will be after the write.
 * @returns At most one issue, on the `defaultScopes` field.
 * @example
 * defaultScopeIssues("oauth", ["openid"], ["notes:read"]);
 * // [{ path: "defaultScopes", message: "Not in this client's allowed scopes: notes:read" }]
 */
export function defaultScopeIssues(
  kind: EndpointKind,
  allowedScopes: readonly string[],
  defaultScopes: readonly string[],
): readonly DefaultScopeIssue[] {
  if (defaultScopes.length === 0) {
    return [];
  }
  if (kind === "smart") {
    return [
      {
        path: "defaultScopes",
        message:
          "Not available on a SMART on FHIR endpoint, where an app must request its scopes",
      },
    ];
  }
  const allowed = new Set(allowedScopes);
  const outside = defaultScopes.filter((scope) => !allowed.has(scope));
  return outside.length === 0
    ? []
    : [
        {
          path: "defaultScopes",
          message: `Not in this client's allowed scopes: ${outside.join(", ")}`,
        },
      ];
}
