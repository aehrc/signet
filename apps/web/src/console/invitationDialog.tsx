/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A newly made invitation link, and the two ways of passing it on.
 *
 * The link is shown here once: the server keeps only its hash, so closing the
 * dialog without sending it means making another. Signet sends no mail, so the
 * dialog offers the administrator's own mail client through a `mailto:` link, and a
 * Copy link button beside it for a machine where no mail client is set up - on such
 * a machine the `mailto:` link does nothing at all, which is why it is not the only
 * way out.
 *
 * The email address is used for the `mailto:` link's recipient and nothing else. It
 * starts as the account's own address where one is recorded, and what is typed here
 * is never sent to Signet and never stored.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { invitationMailto } from "./invitationMailto.js";
import { describeError } from "../api/errors.js";
import { Dialog } from "../components/dialog.js";
import { TextField } from "../components/fields.js";
import { ErrorAlert, InfoAlert } from "../components/layout.js";
import { formatInstant } from "../formatting/values.js";

import type { IssuedInvitationView } from "../api/types.js";

/** What the last press of Copy link did. */
type CopyState =
  | { readonly kind: "idle" }
  | { readonly kind: "copied" }
  | { readonly kind: "failed"; readonly cause: string };

interface InvitationDialogProps {
  readonly invitation: IssuedInvitationView;
  readonly username: string;
  /** The tenant the account belongs to, which the message names. */
  readonly tenantName: string;
  /** The account's recorded email address, or null where it has none. */
  readonly recipient: string | null;
  readonly onClose: () => void;
}

/** The dialog showing a new invitation link. */
export function InvitationDialog({
  invitation,
  username,
  tenantName,
  onClose,
  recipient,
}: Readonly<InvitationDialogProps>) {
  const [email, setEmail] = useState(recipient ?? "");
  const [copy, setCopy] = useState<CopyState>({ kind: "idle" });

  const copyLink = async () => {
    try {
      // Inside the try because `navigator.clipboard` is absent outside a secure
      // context, and reading a method off it then throws rather than rejecting.
      await navigator.clipboard.writeText(invitation.url);
      setCopy({ kind: "copied" });
    } catch (error) {
      setCopy({ kind: "failed", cause: describeError(error) });
    }
  };

  return (
    <Dialog title={`Invitation for ${username}`} onClose={onClose}>
      <p>
        Send this link to the person who will use the account. It lets them
        choose a password once, and stops working on{" "}
        {formatInstant(invitation.expiresAt)}. It is shown only now: Signet
        keeps a hash of it, so a lost link is replaced, not recovered.
      </p>
      <code className="signet-chip">{invitation.url}</code>

      <TextField
        label="Email address"
        type="email"
        value={email}
        onChange={setEmail}
        autoComplete="off"
        hint="Fills in the recipient of the message. It is not sent to Signet or stored."
      />

      <div className="mere-row">
        <a
          className="mere-btn mere-btn-primary"
          href={invitationMailto({
            to: email,
            tenantName,
            username,
            url: invitation.url,
            expiresAt: invitation.expiresAt,
          })}
        >
          Open in mail client
        </a>
        <button
          type="button"
          className="mere-btn"
          onClick={() => {
            void copyLink();
          }}
        >
          Copy link
        </button>
      </div>
      <p>
        If no message opens, this computer has no mail client set up. Copy the
        link and send it another way.
      </p>

      {copy.kind === "copied" ? (
        <InfoAlert>Link copied to the clipboard.</InfoAlert>
      ) : null}
      {copy.kind === "failed" ? (
        <ErrorAlert message={`The link could not be copied: ${copy.cause}`}>
          <p>Select it above and copy it by hand.</p>
        </ErrorAlert>
      ) : null}
    </Dialog>
  );
}
