/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The layout pieces every page is built from, each a thin wrapper over a Mere
 * component so a page says what it wants rather than which classes it takes.
 *
 * ## Text size on a phone
 *
 * Mere sizes text from its density tokens, which follow the pointer: with touch,
 * body text, labels, buttons and inputs are 16px - the size below which a mobile
 * browser zooms a focused field - and hints, errors, badges and table headers are
 * 13px. Signet follows that scale. Running prose addressed to the reader - page
 * and panel descriptions, empty states, alerts - is written at body size, through
 * `signet-lede` or a plain paragraph; `mere-hint` and `mere-error` are the
 * annotation layer beside a control. `e2e/tests/responsive.spec.ts` measures the
 * first and exempts the second.
 *
 * ## Long values
 *
 * Almost every long value in this product - an issuer, a JWKS URL, a client
 * identifier, a key thumbprint - is one word with nothing in it to break at, and a
 * page that scrolls sideways on a phone usually has exactly one of those in it.
 * `signet-heading` and `signet-copyable` let such a word break anywhere, and Mere's
 * key-value list does the same for its values.
 *
 * Author: John Grimes
 */

import {
  CheckIcon,
  CircleAlertIcon,
  CopyIcon,
  InboxIcon,
  InfoIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { useId, useState } from "react";

import { describeError } from "../api/errors.js";

import type { ReactNode } from "react";

interface PageHeaderProps {
  readonly title: string;
  /** One sentence saying what this page is for, or what it decides. */
  readonly description?: ReactNode;
  /** Buttons, aligned to the trailing edge. */
  readonly actions?: ReactNode;
}

/**
 * The title block at the top of a page.
 *
 * @returns A Mere page header holding the page's only `h1`.
 */
export function PageHeader({
  title,
  description,
  actions,
}: Readonly<PageHeaderProps>) {
  return (
    <div className="mere-page-header">
      <div className="signet-heading">
        <h1>{title}</h1>
        {description === undefined ? null : (
          <p className="signet-lede">{description}</p>
        )}
      </div>
      {actions === undefined ? null : <div className="mere-row">{actions}</div>}
    </div>
  );
}

interface PanelProps {
  /** Anchor target, for a link that scrolls to this panel. */
  readonly id?: string;
  readonly title?: string;
  /** Shown under the title; ignored when there is no title. */
  readonly description?: ReactNode;
  readonly actions?: ReactNode;
  readonly children: ReactNode;
}

/**
 * A titled, bordered group of related content on a page that has several.
 *
 * @returns A Mere panel, named by its title when it has one.
 */
export function Panel({
  id,
  title,
  description,
  actions,
  children,
}: Readonly<PanelProps>) {
  const titleId = useId();

  return (
    <section
      id={id}
      className="mere-panel"
      aria-labelledby={title === undefined ? undefined : titleId}
    >
      {title === undefined && actions === undefined ? null : (
        <div className="mere-panel-header">
          <div className="signet-heading">
            {title === undefined ? null : (
              <h2 className="mere-panel-title" id={titleId}>
                {title}
              </h2>
            )}
            {title === undefined || description === undefined ? null : (
              <p className="signet-lede">{description}</p>
            )}
          </div>
          {actions === undefined ? null : (
            <div className="mere-row">{actions}</div>
          )}
        </div>
      )}
      <div className="mere-panel-body">{children}</div>
    </section>
  );
}

interface EmptyStateProps {
  readonly title: string;
  /** What this thing is, and why the reader might want one. */
  readonly description: ReactNode;
  readonly action?: ReactNode;
}

/**
 * What a list shows when it is empty.
 *
 * Always says what the missing thing *is*, rather than only that there is none of
 * it: an empty endpoint list is the first screen a new operator sees, and "no
 * endpoints" alone tells them nothing about what to do next.
 *
 * @returns A Mere empty state.
 */
export function EmptyState({
  title,
  description,
  action,
}: Readonly<EmptyStateProps>) {
  return (
    <div className="mere-empty">
      <InboxIcon className="mere-icon" />
      <h3 className="mere-empty-title">{title}</h3>
      <p>{description}</p>
      {action}
    </div>
  );
}

/**
 * A failure message that stays until it is resolved.
 *
 * @returns A Mere danger alert, announced at once.
 */
export function ErrorAlert({
  message,
  children,
}: Readonly<{ readonly message: string; readonly children?: ReactNode }>) {
  return (
    <div className="mere-alert mere-alert-danger" role="alert">
      <CircleAlertIcon className="mere-icon" />
      <div className="mere-alert-body">
        <p className="mere-alert-title">{message}</p>
        {children}
      </div>
    </div>
  );
}

/**
 * A brief note that something succeeded, or a caveat about what it did.
 *
 * @returns A Mere info alert, announced politely.
 */
export function InfoAlert({
  children,
}: Readonly<{ readonly children: ReactNode }>) {
  return (
    <div className="mere-alert mere-alert-info" role="status">
      <InfoIcon className="mere-icon" />
      <div className="mere-alert-body">{children}</div>
    </div>
  );
}

/**
 * What a "check this remote thing" button says before it has anything to show.
 *
 * Two console pages ask Signet to reach out to somebody else's server and report
 * back - the upstream identity provider's discovery document, and a trust anchor's
 * published keys - and the three answers that are not the answer are identical for
 * both: the request itself failed, nobody has pressed the button yet, or the far
 * end replied with a problem. Only the success has anything page-specific in it,
 * so only the success is the caller's to render.
 *
 * The caller narrows its own result before passing children, because a component
 * boundary loses the narrowing: `children` is built by the caller and shown here
 * only when there is something to show.
 *
 * `result` is the check's outcome, or undefined before it has run; `error` is why
 * the request itself failed, if it did; `children` is what a success looks like.
 */
export function CheckOutcome({
  result,
  error,
  children,
}: Readonly<{
  readonly result:
    | { readonly ok: true }
    | {
        readonly ok: false;
        readonly problem: string;
        readonly description: string;
      }
    | undefined;
  readonly error: unknown;
  readonly children: ReactNode;
}>) {
  if (error !== null && error !== undefined) {
    return <ErrorAlert message={describeError(error)} />;
  }
  if (result === undefined) {
    return null;
  }
  if (!result.ok) {
    return <ErrorAlert message={`${result.problem}: ${result.description}`} />;
  }
  return <>{children}</>;
}

/**
 * The placeholder shown while a query is in flight.
 *
 * @returns A spinner beside the words, announced as a status.
 */
export function Loading({ label }: Readonly<{ readonly label?: string }>) {
  return (
    <div className="mere-row" role="status">
      <span className="mere-spinner" aria-hidden="true" />
      <span>{label ?? "Loading…"}</span>
    </div>
  );
}

/**
 * One label-and-value pair of a {@link DetailList}.
 *
 * @returns The pair, wrapped in the `div` Mere's key-value list expects.
 */
export function DetailRow({
  label,
  children,
}: Readonly<{ readonly label: string; readonly children: ReactNode }>) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/**
 * The attributes of one record, as {@link DetailRow}s.
 *
 * @returns A Mere key-value list.
 */
export function DetailList({
  children,
}: Readonly<{ readonly children: ReactNode }>) {
  return <dl className="mere-kv">{children}</dl>;
}

/**
 * A value worth reading exactly, with a way to copy it.
 *
 * Issuers, JWKS URLs and client identifiers are all pasted into somebody else's
 * configuration, and a transcription error in any of them produces a failure that
 * looks like a Signet bug.
 *
 * The button is icon-only, and reports its own success: the copy icon becomes a
 * green check for a moment, so a press that did something looks different from a
 * press that did not.
 *
 * @returns The value beside a copy button.
 */
export function CopyableValue({
  value,
  label,
}: Readonly<{ readonly value: string; readonly label?: string }>) {
  const [copied, setCopied] = useState(false);

  return (
    <div className="signet-copyable">
      <span>{value}</span>
      <button
        type="button"
        className="mere-btn mere-btn-quiet mere-btn-sm mere-btn-icon"
        aria-label={label === undefined ? "Copy" : `Copy ${label}`}
        onClick={() => {
          void navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => {
            setCopied(false);
          }, 2000);
        }}
      >
        {copied ? (
          <CheckIcon className="mere-icon signet-success" />
        ) : (
          <CopyIcon className="mere-icon" />
        )}
      </button>
    </div>
  );
}

/**
 * A credential the server will never show again.
 *
 * Visually distinct from an ordinary value, and says so in words: a client secret
 * or a personal access token exists in exactly one response, and an operator who
 * navigates away without copying it has to rotate rather than look it up.
 *
 * @returns A warning alert holding the value and a copy button.
 */
export function ShownOnce({
  title,
  value,
}: Readonly<{ readonly title: string; readonly value: string }>) {
  return (
    <div className="mere-alert mere-alert-warning" role="status">
      <TriangleAlertIcon className="mere-icon" />
      <div className="mere-alert-body">
        <p className="mere-alert-title">{title}</p>
        <p>
          Copy it now. It is stored only as a hash, so this is the one time it
          can be read - a lost credential is rotated, not recovered.
        </p>
        <CopyableValue value={value} label={title} />
      </div>
    </div>
  );
}
