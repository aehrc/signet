/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The tenant's logo: what its end users see in place of the Signet wordmark.
 *
 * The preview draws each colour scheme in that scheme's own colours, rather than in
 * whichever scheme the operator's own system happens to be in. A logo with dark
 * lettering looks fine on the operator's light screen and is invisible to a patient
 * whose phone is in dark mode, and the only way to see that before the patient does
 * is to be shown both.
 *
 * Each preview box sets its own `color-scheme`. Mere's colour tokens are
 * `light-dark()` pairs held in custom properties, which resolve against the scheme
 * of the element that uses them, so the surface, border and text inside a box take
 * that box's scheme whatever the page's is.
 *
 * Author: John Grimes
 */

import { useId } from "react";

import { describeError } from "../api/errors.js";
import { useRemoveLogo, useUploadLogo } from "../api/queries.js";
import { ErrorAlert, InfoAlert, Loading, Panel } from "../components/layout.js";
import { useTenantBranding } from "../endUser/queries.js";

import type { LogoVariant, TenantBranding } from "@signet/core";

/** What the file picker offers. The server decides from the bytes regardless. */
const ACCEPTED_FILES =
  "image/png,image/jpeg,image/webp,image/svg+xml,.png,.jpg,.jpeg,.webp,.svg";

/** How each variant is named in the panel and in its outcome messages. */
const VARIANT_LABELS: Readonly<Record<LogoVariant, string>> = {
  light: "Logo",
  dark: "Dark-scheme variant",
};

interface LogoPanelProps {
  readonly tenant: string;
  readonly mayAdminister: boolean;
}

/** The tenant's logo and its dark-scheme variant, with a preview of each scheme. */
export function LogoPanel({ tenant, mayAdminister }: Readonly<LogoPanelProps>) {
  const branding = useTenantBranding(tenant);
  const upload = useUploadLogo(tenant);
  const removal = useRemoveLogo(tenant);
  const pending = upload.isPending || removal.isPending;

  return (
    <Panel
      title="Logo"
      description="Shown in place of the Signet wordmark on this tenant's sign-in, consent and other end-user pages, and in this console's top bar. The pages are then titled with the tenant's name. PNG, JPEG, WebP or SVG, up to 256 KB."
    >
      {branding === undefined ? (
        <Loading />
      ) : (
        <>
          <Preview branding={branding} />
          {mayAdminister ? (
            <div className="mere-stack">
              {(["light", "dark"] as const).map((variant) => (
                <VariantRow
                  key={variant}
                  variant={variant}
                  held={
                    variant === "light"
                      ? branding !== null
                      : (branding?.darkLogoUrl ?? null) !== null
                  }
                  // A dark variant replaces the logo, so there must be one first.
                  disabledReason={
                    variant === "dark" && branding === null
                      ? "Upload the logo first."
                      : undefined
                  }
                  pending={pending}
                  onChoose={(file) => {
                    removal.reset();
                    upload.mutate({ variant, file });
                  }}
                  onRemove={() => {
                    const consequence =
                      variant === "light"
                        ? " Its dark-scheme variant is removed with it, and the pages go back to the Signet wordmark."
                        : "";
                    if (
                      globalThis.confirm(
                        `Remove the ${VARIANT_LABELS[variant].toLowerCase()}?${consequence}`,
                      )
                    ) {
                      upload.reset();
                      removal.mutate(variant);
                    }
                  }}
                />
              ))}
            </div>
          ) : (
            <p>Only an owner or an admin may change the logo.</p>
          )}
        </>
      )}

      {upload.isPending ? <Loading label="Uploading…" /> : null}
      {removal.isPending ? <Loading label="Removing…" /> : null}
      {upload.isError ? (
        <ErrorAlert message={describeError(upload.error)} />
      ) : null}
      {removal.isError ? (
        <ErrorAlert message={describeError(removal.error)} />
      ) : null}
      {upload.isSuccess ? (
        <InfoAlert>
          {VARIANT_LABELS[upload.variables.variant]} uploaded.
        </InfoAlert>
      ) : null}
      {removal.isSuccess ? (
        <InfoAlert>{VARIANT_LABELS[removal.variables]} removed.</InfoAlert>
      ) : null}
    </Panel>
  );
}

/** The header each colour scheme will show, drawn in that scheme's colours. */
function Preview({ branding }: Readonly<{ branding: TenantBranding | null }>) {
  const schemes = [
    {
      scheme: "light",
      className: "signet-logo-preview signet-scheme-light",
      label: "Light scheme",
      url: branding?.logoUrl,
    },
    {
      scheme: "dark",
      className: "signet-logo-preview signet-scheme-dark",
      label: "Dark scheme",
      url: branding?.darkLogoUrl ?? branding?.logoUrl,
    },
  ] as const;

  return (
    <div className="signet-logo-previews">
      {schemes.map((scheme) => (
        <figure key={scheme.scheme} className={scheme.className}>
          <div className="signet-brand-mark">
            {scheme.url === undefined ? (
              <span className="signet-wordmark">Signet</span>
            ) : (
              <img
                src={scheme.url}
                alt={`${branding?.name ?? ""} in the ${scheme.label.toLowerCase()}`}
              />
            )}
          </div>
          <figcaption className="mere-hint">{scheme.label}</figcaption>
        </figure>
      ))}
    </div>
  );
}

interface VariantRowProps {
  readonly variant: LogoVariant;
  /** Whether the tenant currently holds this variant. */
  readonly held: boolean;
  readonly disabledReason: string | undefined;
  readonly pending: boolean;
  readonly onChoose: (file: File) => void;
  readonly onRemove: () => void;
}

/** Upload, replace or remove one variant. */
function VariantRow({
  variant,
  held,
  disabledReason,
  pending,
  onChoose,
  onRemove,
}: Readonly<VariantRowProps>) {
  const label = VARIANT_LABELS[variant];
  // Fixed rather than generated: the end-to-end suite uploads through `#logo-light`.
  const inputId = `logo-${variant}`;
  const hintId = useId();

  return (
    <div className="mere-field">
      <label htmlFor={inputId} className="mere-label">
        {held
          ? `Replace the ${label.toLowerCase()}`
          : `Upload a ${label.toLowerCase()}`}
      </label>
      <p className="mere-hint" id={hintId}>
        {disabledReason ??
          (variant === "light"
            ? "Shown on every end-user page."
            : "Optional. Shown instead of the logo when the reader's system uses a dark colour scheme.")}
      </p>
      <div className="mere-row">
        <input
          id={inputId}
          type="file"
          accept={ACCEPTED_FILES}
          className="signet-file-input"
          aria-describedby={hintId}
          disabled={pending || disabledReason !== undefined}
          onChange={(event) => {
            const file = event.target.files?.[0];
            // Cleared so that choosing the same file again is still a change.
            event.target.value = "";
            if (file !== undefined) {
              onChoose(file);
            }
          }}
        />
        {held ? (
          <button
            type="button"
            className="mere-btn mere-btn-quiet"
            disabled={pending}
            onClick={onRemove}
          >
            Remove
          </button>
        ) : null}
      </div>
    </div>
  );
}
