/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The end-user surfaces' server state, through TanStack Query.
 *
 * The same reasoning as the console's: server state belongs in a query cache rather than
 * in an effect that assigns to component state. It also removes the hand-rolled loading
 * and failure bookkeeping from three pages that would each have got it slightly
 * differently.
 *
 * The interaction is a query with `staleTime: 0` and no retry. Its answer is a step in a
 * flow: a refetch is exactly what should happen after each post, and a retry of a refusal
 * would repeat an authorization decision.
 *
 * Author: John Grimes
 */

import { startAuthentication } from "@simplewebauthn/browser";
import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";

import { passwordChangeBody } from "./accountSecurity.js";
import {
  acceptInvitation,
  beginAccountPasskeyRegistration,
  changePassword,
  completeAccountPasskeyRegistration,
  manageSignIn,
  manageSignInWithPasskey,
  manageSignOut,
  readAccount,
  readAuthorizations,
  readBranding,
  readInteraction,
  readInvitation,
  readPortal,
  recoverPassword,
  removeAccountPasskey,
  requestPasskeySignInOptions,
  requestPasswordChangePasskeyOptions,
  revokeAuthorization,
  submitConsent,
  submitContext,
  submitLogin,
  submitPasskeyLogin,
} from "./api.js";

import type { LoginCredentials } from "./api.js";
import type { PasskeyRegistration, PasskeyRemoval } from "../api/types.js";
import type { TenantBranding } from "@signet/core";
import type { AuthenticationResponseJSON } from "@simplewebauthn/browser";

/** The query key of a tenant's branding, which the console's uploads invalidate. */
export function brandingKey(tenant: string) {
  return ["branding", tenant] as const;
}

/**
 * Reads a tenant's branding, as the value `BrandingContext` carries.
 *
 * Undefined while the read is in flight, and null - the Signet wordmark - when the
 * tenant has no logo or the read failed. No retry: a page that cannot read its
 * branding is better off with the wordmark than with an empty header held open
 * through three more attempts.
 *
 * @param tenant - The tenant's slug, or undefined to read nothing.
 * @returns The branding to provide.
 */
export function useTenantBranding(
  tenant: string | undefined,
): TenantBranding | null | undefined {
  const query = useQuery({
    queryKey: brandingKey(tenant ?? ""),
    queryFn: async () => await readBranding(tenant ?? ""),
    enabled: tenant !== undefined,
    retry: false,
  });
  return query.isPending ? undefined : (query.data ?? null);
}

/** The query key of an authorization's current step. */
function interactionKey(tenant: string, endpoint: string, session: string) {
  return ["interaction", tenant, endpoint, session] as const;
}

/** The query key of what the signed-in person has granted on an endpoint. */
function authorizationsKey(tenant: string, endpoint: string) {
  return ["authorizations", tenant, endpoint] as const;
}

/** The query key of the signed-in person's account, as the management page reads it. */
function accountKey(tenant: string, endpoint: string) {
  return ["account", tenant, endpoint] as const;
}

/**
 * Refreshes everything the management page read for whoever is signed in.
 *
 * After a sign-in of any kind - password, passkey, or a recovered password - the page
 * must be read again as the person who is now signed in.
 */
async function refreshManagement(
  client: QueryClient,
  tenant: string,
  endpoint: string,
): Promise<void> {
  await Promise.all([
    client.invalidateQueries({ queryKey: authorizationsKey(tenant, endpoint) }),
    client.invalidateQueries({ queryKey: accountKey(tenant, endpoint) }),
  ]);
}

/**
 * Runs an unauthenticated passkey ceremony at the endpoint: fetches the options, and
 * has the browser ask the person to verify themselves.
 *
 * @param tenant - The tenant's slug.
 * @param endpoint - The endpoint's slug.
 * @returns The assertion to post to whichever route is signing the person in.
 */
async function passkeySignInAssertion(
  tenant: string,
  endpoint: string,
): Promise<AuthenticationResponseJSON> {
  return await startAuthentication({
    optionsJSON: await requestPasskeySignInOptions(tenant, endpoint),
  });
}

/** Reads the current step of an authorization. */
export function useInteractionState(
  tenant: string,
  endpoint: string,
  session: string,
) {
  return useQuery({
    queryKey: interactionKey(tenant, endpoint, session),
    queryFn: async () => await readInteraction(tenant, endpoint, session),
    retry: false,
    // Every post returns the next step and seeds this, so there is nothing to gain
    // from treating a previous answer as fresh.
    staleTime: 0,
    refetchOnWindowFocus: false,
  });
}

/**
 * Advances the authorization one step.
 *
 * One mutation for all three posts, because they differ only in which endpoint they
 * call and every one of them returns the same thing: the step the session is now on.
 * The result seeds the query, so the page re-renders from the server's answer rather
 * than from an assumption about what the post did.
 */
export function useAdvanceInteraction(
  tenant: string,
  endpoint: string,
  session: string,
) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (
      step:
        | { readonly kind: "login"; readonly credentials: LoginCredentials }
        | {
            readonly kind: "context";
            readonly chosen: {
              readonly patient?: string;
              readonly encounter?: string;
            };
          }
        | { readonly kind: "consent"; readonly approve: boolean },
    ) => {
      if (step.kind === "login") {
        return await submitLogin(tenant, endpoint, session, step.credentials);
      }
      if (step.kind === "context") {
        return await submitContext(tenant, endpoint, session, step.chosen);
      }
      return await submitConsent(tenant, endpoint, session, step.approve);
    },
    onSuccess: (next) => {
      client.setQueryData(interactionKey(tenant, endpoint, session), next);
    },
  });
}

/**
 * Signs in to an authorization with a passkey: both halves of the ceremony, as one
 * action.
 *
 * Its own mutation rather than a fourth kind of {@link useAdvanceInteraction}, so the
 * page can word a dismissed browser prompt apart from a refused password. Like the
 * other posts, the step it returns seeds the interaction.
 */
export function usePasskeyLogin(
  tenant: string,
  endpoint: string,
  session: string,
) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async () =>
      await submitPasskeyLogin(
        tenant,
        endpoint,
        session,
        await passkeySignInAssertion(tenant, endpoint),
      ),
    onSuccess: (next) => {
      client.setQueryData(interactionKey(tenant, endpoint, session), next);
    },
  });
}

/** Reads what an end user has granted on this endpoint. */
export function useAuthorizations(tenant: string, endpoint: string) {
  return useQuery({
    queryKey: authorizationsKey(tenant, endpoint),
    queryFn: async () => await readAuthorizations(tenant, endpoint),
    retry: false,
    refetchOnWindowFocus: false,
  });
}

/** Signs an end user in to the management page. */
export function useManageSignIn(tenant: string, endpoint: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (credentials: LoginCredentials) =>
      await manageSignIn(tenant, endpoint, credentials),
    onSuccess: async () => {
      await refreshManagement(client, tenant, endpoint);
    },
  });
}

/** Signs an end user in to the management page with a passkey. */
export function useManagePasskeySignIn(tenant: string, endpoint: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async () =>
      await manageSignInWithPasskey(
        tenant,
        endpoint,
        await passkeySignInAssertion(tenant, endpoint),
      ),
    onSuccess: async () => {
      await refreshManagement(client, tenant, endpoint);
    },
  });
}

/**
 * Sets a forgotten password, proven by a passkey gesture, and signs the person in.
 *
 * The browser prompt is raised only once the new password has been chosen, so the one
 * gesture both proves who the person is and completes the recovery.
 *
 * `onRecovered` is called from the mutation's own success handler, before the page's
 * queries are refreshed, rather than passed to `mutate`. The refresh is what replaces
 * the recovery form with the signed-in page, and React Query skips a `mutate`
 * callback whose component has unmounted - so a callback given there would never run.
 *
 * @param tenant - The tenant's slug.
 * @param endpoint - The endpoint's slug.
 * @param onRecovered - Called once the new password is set and the session open.
 */
export function useRecoverPassword(
  tenant: string,
  endpoint: string,
  onRecovered: () => void,
) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (password: string) =>
      await recoverPassword(tenant, endpoint, {
        password,
        assertion: await passkeySignInAssertion(tenant, endpoint),
      }),
    onSuccess: async () => {
      onRecovered();
      await refreshManagement(client, tenant, endpoint);
    },
  });
}

/** Signs an end user out, and forgets what was read while they were signed in. */
export function useManageSignOut(tenant: string, endpoint: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      await manageSignOut(tenant, endpoint);
    },
    onSuccess: () => {
      // Removed rather than invalidated: an invalidation would refetch, and the
      // refetch would 401 and briefly render an error where a sign-in form belongs.
      client.removeQueries({ queryKey: authorizationsKey(tenant, endpoint) });
      client.removeQueries({ queryKey: accountKey(tenant, endpoint) });
    },
  });
}

/** Withdraws one app's access. */
export function useRevokeAuthorization(tenant: string, endpoint: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (clientId: string) =>
      await revokeAuthorization(tenant, endpoint, clientId),
    onSettled: async () => {
      // On settled rather than on success: if the revocation failed, the list must
      // still be reloaded, because what it shows would otherwise be a guess.
      await client.invalidateQueries({
        queryKey: authorizationsKey(tenant, endpoint),
      });
    },
  });
}

/** Reads the signed-in person's account: who they are, and their passkeys. */
export function useAccount(tenant: string, endpoint: string) {
  return useQuery({
    queryKey: accountKey(tenant, endpoint),
    queryFn: async () => await readAccount(tenant, endpoint),
    retry: false,
    refetchOnWindowFocus: false,
  });
}

/**
 * Begins registering a passkey, confirming the current password.
 *
 * A mutation rather than a query: it writes a challenge, and it must happen when the
 * person presses the button rather than when a component mounts.
 */
export function useAccountPasskeyOptions(tenant: string, endpoint: string) {
  return useMutation({
    mutationFn: async (password: string) =>
      await beginAccountPasskeyRegistration(tenant, endpoint, password),
  });
}

/** Stores the passkey the browser has just created. */
export function useAddAccountPasskey(tenant: string, endpoint: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (registration: PasskeyRegistration) =>
      await completeAccountPasskeyRegistration(tenant, endpoint, registration),
    onSuccess: async () => {
      await client.invalidateQueries({
        queryKey: accountKey(tenant, endpoint),
      });
    },
  });
}

/** Removes one of the signed-in person's passkeys, confirming the current password. */
export function useRemoveAccountPasskey(tenant: string, endpoint: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (removal: PasskeyRemoval) => {
      await removeAccountPasskey(tenant, endpoint, removal);
    },
    onSuccess: async () => {
      await client.invalidateQueries({
        queryKey: accountKey(tenant, endpoint),
      });
    },
  });
}

/**
 * Changes the signed-in person's password, confirmed by the current one or by a
 * passkey gesture in its place.
 *
 * For a passkey, the options are fetched and the browser prompt raised inside the
 * mutation, so the form shows one pending state from the press to the answer.
 */
export function useChangePassword(tenant: string, endpoint: string) {
  return useMutation({
    mutationFn: async (
      change:
        | {
            readonly password: string;
            readonly method: "password";
            readonly currentPassword: string;
          }
        | { readonly password: string; readonly method: "passkey" },
    ) => {
      const credential =
        change.method === "password"
          ? {
              kind: "password" as const,
              currentPassword: change.currentPassword,
            }
          : {
              kind: "passkey" as const,
              assertion: await startAuthentication({
                optionsJSON: await requestPasswordChangePasskeyOptions(
                  tenant,
                  endpoint,
                ),
              }),
            };
      await changePassword(
        tenant,
        endpoint,
        passwordChangeBody(change.password, credential),
      );
    },
  });
}

/** Reads what an invitation link is for. */
export function useInvitationDetails(tenant: string, token: string) {
  return useQuery({
    queryKey: ["invitation-link", tenant, token],
    queryFn: async () => await readInvitation(tenant, token),
    retry: false,
    refetchOnWindowFocus: false,
  });
}

/** Chooses the account's password, spending the invitation link. */
export function useAcceptInvitation(tenant: string, token: string) {
  return useMutation({
    mutationFn: async (password: string) =>
      await acceptInvitation(tenant, token, password),
  });
}

/**
 * Reads what the developer portal needs to know about its endpoint.
 *
 * Not retried: the refusal that matters is a 404 for an endpoint that takes no
 * self-serve requests, and asking again would not change it.
 */
export function usePortal(tenant: string, endpoint: string) {
  return useQuery({
    queryKey: ["portal", tenant, endpoint],
    queryFn: async () => await readPortal(tenant, endpoint),
    retry: false,
  });
}
