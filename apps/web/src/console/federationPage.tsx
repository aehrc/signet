/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The endpoint's upstream identity provider.
 *
 * Federation is configured in one form and verified with one button, and the second
 * is the reason this page is worth having. A federation that is wrong fails between
 * two servers, at the moment somebody is standing at a login page - so the page
 * lets an operator ask Signet to fetch the provider's discovery document and say
 * exactly what it found, before anybody tries to sign in.
 *
 * The redirect URI is displayed rather than edited. It is derived from the
 * endpoint's own issuer, and the operator's job is to paste it into the provider's
 * registration - which is the transcription that goes wrong, so it is copyable.
 *
 * The client secret is write-only. The form shows whether one is stored and leaves
 * the field blank; saving with it blank keeps what is there, which is what makes it
 * possible to fix a claim mapping without re-entering a credential.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { roleAllows, useEndpointContext } from "./useConsole.js";
import { describeError, issuesByField } from "../api/errors.js";
import { useIdpAction, useIdpCheck, useIdpConfig } from "../api/queries.js";
import { SubmitButton, TextField } from "../components/fields.js";
import {
  CheckOutcome,
  CopyableValue,
  DetailList,
  DetailRow,
  EmptyState,
  ErrorAlert,
  InfoAlert,
  Loading,
  PageHeader,
  Panel,
} from "../components/layout.js";
import { formatInstant } from "../formatting/values.js";
import {
  federationFormValues,
  federationRequestBody,
} from "../forms/federationEdit.js";

import type { FederationForm } from "../forms/federationEdit.js";

/** The federation settings page. */
export function FederationPage() {
  const { tenant, endpointSlug, endpoint, role } = useEndpointContext();
  const config = useIdpConfig(tenant, endpointSlug);
  const act = useIdpAction(tenant, endpointSlug);
  const check = useIdpCheck(tenant, endpointSlug);
  const [form, setForm] = useState<FederationForm | undefined>();

  const mayEdit = roleAllows(role, "admin");
  const current = config.data ?? null;
  // Derived during render rather than synced by an effect: the loaded configuration
  // is the form's starting point until somebody types, and after that their edits
  // are what the form shows.
  const values = form ?? federationFormValues(current, endpoint.kind);
  const issues = issuesByField(act.error);

  /** Updates one field. */
  const set = (field: keyof FederationForm) => (value: string) => {
    setForm({ ...values, [field]: value });
  };

  if (config.isPending) {
    return <Loading label="Loading the identity provider" />;
  }

  return (
    <>
      <PageHeader
        title="Identity provider"
        description="Sign end users in through an external OpenID Connect provider, and map its claims onto the identity a policy can use."
      />

      {config.error === null ? null : (
        <ErrorAlert message={describeError(config.error)} />
      )}

      {endpoint.authMode === "oidc" ? null : (
        <InfoAlert>
          This endpoint&rsquo;s sign-in mode is <code>{endpoint.authMode}</code>
          , so what is configured here is not used. Change the mode on the
          overview page to federate.
        </InfoAlert>
      )}

      <Panel
        title="Provider"
        description="The issuer is compared exactly against the provider's discovery document, so a trailing slash matters."
      >
        <form
          className="mere-form"
          onSubmit={(event) => {
            event.preventDefault();
            act.mutate({
              kind: "save",
              config: federationRequestBody(values, endpoint.kind),
            });
          }}
        >
          <TextField
            label="Issuer"
            value={values.issuer}
            onChange={set("issuer")}
            type="url"
            placeholder="https://sso.example.org"
            hint="Signet fetches /.well-known/openid-configuration beneath this."
            error={issues["issuer"]}
            disabled={!mayEdit}
            required
          />
          <TextField
            label="Display name"
            value={values.displayName}
            onChange={set("displayName")}
            placeholder="St Elsewhere SSO"
            hint="What the sign-in button says. Left blank, the page uses neutral wording rather than showing the issuer."
            error={issues["displayName"]}
            disabled={!mayEdit}
          />
          <TextField
            label="Client ID"
            value={values.clientId}
            onChange={set("clientId")}
            hint="What the provider registered Signet as."
            error={issues["clientId"]}
            disabled={!mayEdit}
            required
          />
          <TextField
            label="Client secret"
            value={values.clientSecret}
            onChange={set("clientSecret")}
            type="password"
            autoComplete="new-password"
            hint={
              current?.hasClientSecret === true
                ? "A secret is stored. Leave this blank to keep it."
                : "Leave blank if the provider registered Signet as a public client; PKCE protects the exchange either way."
            }
            error={issues["clientSecret"]}
            disabled={!mayEdit}
          />
          <TextField
            label="Scopes"
            value={values.scopes}
            onChange={set("scopes")}
            hint="Space-delimited. openid is added whether or not you list it - without it the provider returns no ID token."
            error={issues["scopes"]}
            disabled={!mayEdit}
          />

          {mayEdit ? (
            <div className="mere-row">
              <SubmitButton pending={act.isPending}>Save</SubmitButton>
              {current === null ? null : (
                <button
                  type="button"
                  className="mere-btn mere-btn-quiet"
                  onClick={() => {
                    act.mutate({ kind: "remove" });
                    setForm(undefined);
                  }}
                >
                  Stop federating
                </button>
              )}
            </div>
          ) : null}

          {act.error === null ? null : (
            <ErrorAlert message={describeError(act.error)} />
          )}
          {act.isSuccess ? (
            <InfoAlert>
              {act.variables.kind === "save"
                ? "Identity provider saved."
                : "Identity provider removed."}
            </InfoAlert>
          ) : null}
        </form>
      </Panel>

      <Panel
        title="Claim mapping"
        description="Which of the provider's claims become the identity Signet issues tokens about. A claim not named here is not copied - an upstream provider can put anything in a token, and only what you name reaches a policy."
      >
        {/* Not a form of its own: these fields are saved by the provider form
            above, so this only shares its single-column layout. */}
        <div className="mere-form">
          {endpoint.kind === "smart" ? (
            <TextField
              label="FHIR user claim"
              value={values.fhirUser}
              onChange={set("fhirUser")}
              placeholder="fhirUser"
              hint="Yields a relative reference such as Practitioner/123."
              disabled={!mayEdit}
            />
          ) : (
            <TextField
              label="Email claim"
              value={values.email}
              onChange={set("email")}
              placeholder="email"
              hint="Yields the user's email address. The provider's email_verified claim is carried across with it; anything other than true is recorded as unverified."
              disabled={!mayEdit}
            />
          )}
          <TextField
            label="Roles claim"
            value={values.roles}
            onChange={set("roles")}
            placeholder="groups"
            hint="An array, or a space-delimited string. Both are accepted."
            disabled={!mayEdit}
          />
          <TextField
            label="Display name claim"
            value={values.displayNameClaim}
            onChange={set("displayNameClaim")}
            placeholder="name"
            disabled={!mayEdit}
          />
          <TextField
            label="Attribute claims"
            value={values.attributes}
            onChange={set("attributes")}
            placeholder="department, npi"
            hint="Copied verbatim into the user's attributes, where a policy template can read them."
            disabled={!mayEdit}
          />
          {mayEdit ? (
            <p className="signet-muted">Saved with the provider above.</p>
          ) : null}
        </div>
      </Panel>

      <Panel
        title="Register this with the provider"
        description="The provider must be told to redirect back here, exactly."
      >
        {current === null ? (
          <EmptyState
            title="Nothing configured yet"
            description="Save a provider to see the redirect URI to register with it."
          />
        ) : (
          <>
            <CopyableValue label="Redirect URI" value={current.redirectUri} />
            <p className="signet-muted">
              Last checked{" "}
              {current.discoveryCachedAt === null
                ? "never"
                : formatInstant(current.discoveryCachedAt)}
              .
            </p>
            <div className="mere-row">
              <button
                type="button"
                className="mere-btn"
                disabled={check.isPending}
                aria-busy={check.isPending ? true : undefined}
                onClick={() => {
                  check.mutate();
                }}
              >
                Check the provider
              </button>
            </div>
            <CheckResult result={check.data} error={check.error} />
          </>
        )}
      </Panel>
    </>
  );
}

/** What the discovery check found, or why it could not look. */
function CheckResult({
  result,
  error,
}: Readonly<{
  readonly result: ReturnType<typeof useIdpCheck>["data"];
  readonly error: unknown;
}>) {
  return (
    <CheckOutcome result={result} error={error}>
      {result?.ok === true ? <Metadata result={result} /> : null}
    </CheckOutcome>
  );
}

/** What the provider's discovery document says, once it has been read. */
function Metadata({
  result,
}: Readonly<{
  readonly result: Extract<
    ReturnType<typeof useIdpCheck>["data"],
    { ok: true }
  >;
}>) {
  return (
    <div className="mere-stack">
      <InfoAlert>
        The provider answered, and its issuer matches what is configured.
      </InfoAlert>
      <DetailList>
        <DetailRow label="Authorization">
          <code>{result.metadata.authorizationEndpoint}</code>
        </DetailRow>
        <DetailRow label="Token">
          <code>{result.metadata.tokenEndpoint}</code>
        </DetailRow>
        <DetailRow label="JWKS">
          <code>{result.metadata.jwksUri}</code>
        </DetailRow>
        <DetailRow label="Userinfo">
          {result.metadata.userinfoEndpoint === undefined ? (
            "not published"
          ) : (
            <code>{result.metadata.userinfoEndpoint}</code>
          )}
        </DetailRow>
        <DetailRow label="PKCE">
          {result.supportsPkce
            ? "S256 supported"
            : "not advertised - Signet still sends a challenge, but this provider says it will ignore it"}
        </DetailRow>
      </DetailList>
    </div>
  );
}
