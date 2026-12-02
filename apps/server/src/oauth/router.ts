/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Every route that lives under an endpoint's issuer.
 *
 * The mount path and the issuer identifier are derived from the same configured
 * public URL, so what the discovery document advertises and what the server serves
 * cannot diverge - see `./issuer.ts`.
 *
 * CORS is applied selectively. A browser-based public SMART app fetches the
 * discovery documents, the JWKS and the token endpoint from JavaScript, so those
 * must answer cross-origin. `/authorize` is navigated to rather than fetched, and
 * the interaction API is called by Signet's own pages from the same origin;
 * neither gets CORS headers, because a script that could read those responses would
 * be able to read an authorization in progress.
 *
 * Author: John Grimes
 */

import { Hono } from "hono";

import { authorizeHandler } from "./authorize.js";
import {
  clientRegistrationHandler,
  clientRequestStatusHandler,
  portalEndpointHandler,
  submitClientRequestHandler,
} from "./developerPortal.js";
import {
  jwksHandler,
  openIdConfigurationHandler,
  smartConfigurationHandler,
} from "./discovery.js";
import {
  endUserPasskeyOptionsHandler,
  manageAccountHandler,
  managePasskeyRegisterHandler,
  managePasskeyRegistrationOptionsHandler,
  managePasskeyRemoveHandler,
  managePasswordChangeHandler,
  managePasswordPasskeyOptionsHandler,
  managePasswordRecoveryHandler,
  manageSignInWithPasskeyHandler,
} from "./endUserPasskeys.js";
import {
  federationCallbackHandler,
  federationStartHandler,
} from "./federation.js";
import {
  interactionConsentHandler,
  interactionContextHandler,
  interactionLoginHandler,
  interactionPasskeyHandler,
  interactionStateHandler,
} from "./interaction.js";
import { introspectHandler } from "./introspect.js";
import { ISSUER_PATH_PREFIX, withIssuer } from "./issuer.js";
import { launchContextHandler } from "./launchContextEndpoint.js";
import {
  manageAuthorizationsHandler,
  manageRevokeHandler,
  manageSignInHandler,
  manageSignOutHandler,
} from "./manage.js";
import { registerHandler } from "./register.js";
import { revokeHandler } from "./revoke.js";
import { tokenHandler } from "./token.js";
import { userinfoHandler } from "./userinfo.js";
import { publicCors } from "../http/cors.js";
import { rateLimit } from "../http/rateLimit.js";

import type { ServerContext, SignetEnvironment } from "../context.js";

/**
 * Builds the router for `/t/:tenantSlug/e/:endpointSlug/*`.
 *
 * @param context - The server's dependencies.
 */
export function createOAuthRouter(
  context: ServerContext,
): Hono<SignetEnvironment> {
  const router = new Hono<SignetEnvironment>();

  // Every route below resolves the endpoint first, so no handler can be reached
  // without an `EndpointScope` - which is what stops any of them from querying
  // another tenant's rows.
  router.use(`${ISSUER_PATH_PREFIX}/*`, withIssuer(context));

  const path = (suffix: string) => `${ISSUER_PATH_PREFIX}${suffix}`;

  // Discovery and keys: public, cacheable, cross-origin readable.
  const readOnlyCors = publicCors(["GET"]);
  router.use(path("/.well-known/*"), readOnlyCors);
  router.use(path("/jwks"), readOnlyCors);
  router.get(
    path("/.well-known/smart-configuration"),
    smartConfigurationHandler(context),
  );
  router.get(
    path("/.well-known/openid-configuration"),
    openIdConfigurationHandler(context),
  );
  router.get(path("/jwks"), jwksHandler(context));

  // The authorization endpoint. `POST` is refused by the handler on endpoints that
  // do not advertise `authorize-post`, rather than being unrouted, so the refusal
  // can explain itself.
  // Limited by client address: every request writes a session row, and it is
  // reachable with no credential at all. See `../http/rateLimit.js`.
  router.use(path("/authorize"), rateLimit("authorize", context));
  router.get(path("/authorize"), authorizeHandler(context));
  router.post(path("/authorize"), authorizeHandler(context));

  const tokenCors = publicCors(["POST"]);
  router.use(path("/token"), tokenCors);
  router.use(path("/introspect"), tokenCors);
  router.post(
    path("/token"),
    rateLimit("token", context),
    tokenHandler(context),
  );
  router.post(
    path("/introspect"),
    rateLimit("token", context),
    introspectHandler(context),
  );
  router.post(
    path("/revoke"),
    rateLimit("token", context),
    revokeHandler(context),
  );
  router.post(
    path("/launch-context"),
    rateLimit("token", context),
    launchContextHandler(context),
  );
  router.get(path("/userinfo"), userinfoHandler(context));
  // The interaction API, called by the end-user pages on the same origin.
  router.get(path("/interaction/:sessionId"), interactionStateHandler(context));
  // The surfaces that check a password or verify a passkey. Ten a minute per
  // address: see the limit's own documentation for why that is the number.
  router.post(
    path("/interaction/:sessionId/login"),
    rateLimit("signIn", context),
    interactionLoginHandler(context),
  );
  router.post(
    path("/interaction/:sessionId/passkey"),
    rateLimit("signIn", context),
    interactionPasskeyHandler(context),
  );
  // Mints a challenge for a caller who has shown nothing, so it is limited too.
  router.post(
    path("/passkey/options"),
    rateLimit("signIn", context),
    endUserPasskeyOptionsHandler(context),
  );
  router.post(
    path("/interaction/:sessionId/context"),
    interactionContextHandler(context),
  );
  router.post(
    path("/interaction/:sessionId/consent"),
    interactionConsentHandler(context),
  );

  // The upstream federation round trip, for an endpoint in `oidc` auth mode. Both are
  // browser navigations rather than fetches, so neither gets CORS headers.
  router.get(
    path("/federation/start"),
    rateLimit("federation", context),
    federationStartHandler(context),
  );
  router.get(
    path("/federation/callback"),
    rateLimit("federation", context),
    federationCallbackHandler(context),
  );

  // The management endpoint, which SMART advertises as `management_endpoint`. Its own
  // session, because an end user reviewing their authorizations is not in the middle of
  // one - see `./manage.js`.
  // Signing in only: signing out must not be refused because somebody else on
  // the same address was guessing passwords.
  router.post(
    path("/manage/session"),
    rateLimit("signIn", context),
    manageSignInHandler(context),
  );
  router.delete(path("/manage/session"), manageSignOutHandler(context));
  router.get(
    path("/manage/authorizations"),
    manageAuthorizationsHandler(context),
  );
  router.post(path("/manage/revoke"), manageRevokeHandler(context));

  // Passkeys and passwords, at every endpoint of the tenant the account can use; see
  // `./endUserPasskeys.js`. Every route that checks a password or verifies a passkey
  // is limited like the sign-in.
  router.post(
    path("/manage/session/passkey"),
    rateLimit("signIn", context),
    manageSignInWithPasskeyHandler(context),
  );
  router.post(
    path("/manage/password-recovery"),
    rateLimit("signIn", context),
    managePasswordRecoveryHandler(context),
  );
  router.get(path("/manage/account"), manageAccountHandler(context));
  router.post(
    path("/manage/passkeys/options"),
    rateLimit("signIn", context),
    managePasskeyRegistrationOptionsHandler(context),
  );
  router.post(path("/manage/passkeys"), managePasskeyRegisterHandler(context));
  router.delete(
    path("/manage/passkeys/:passkeyId"),
    rateLimit("signIn", context),
    managePasskeyRemoveHandler(context),
  );
  router.post(
    path("/manage/password/passkey-options"),
    managePasswordPasskeyOptionsHandler(context),
  );
  router.post(
    path("/manage/password"),
    rateLimit("signIn", context),
    managePasswordChangeHandler(context),
  );

  // Invitation links issued before accounts moved to the tenant point at the
  // endpoint's old page. The browser keeps the `#token` fragment across a redirect,
  // so sending it to the tenant's page keeps those links working until they expire.
  router.get(path("/invitation"), (c) =>
    c.redirect(`/t/${c.get("issuer").tenant.slug}/invitation`, 308),
  );

  // Vouched dynamic client registration. Off unless the endpoint names a trust
  // anchor, in which case the handler answers 404 - see `./register.js`.
  //
  // The limiter is attached as middleware, so it runs before the rule is looked
  // up rather than after. That is deliberate: an endpoint with no anchor would
  // otherwise offer an unauthenticated caller an unlimited supply of rule
  // lookups, and an endpoint with one would offer an unlimited supply of
  // outbound fetches pointed at the anchor. Both postures are refusals either
  // way, so nothing is disclosed by limiting first.
  router.post(
    path("/register"),
    rateLimit("register", context),
    registerHandler(context),
  );

  // The developer portal. Off unless the endpoint accepts self-serve requests.
  router.get(path("/apps/endpoint"), portalEndpointHandler);
  router.post(
    path("/apps/requests"),
    rateLimit("clientRequest", context),
    submitClientRequestHandler(context),
  );
  router.get(
    path("/apps/requests/:requestId"),
    clientRequestStatusHandler(context),
  );
  router.get(
    path("/apps/registration/:clientId"),
    clientRegistrationHandler(context),
  );

  return router;
}
