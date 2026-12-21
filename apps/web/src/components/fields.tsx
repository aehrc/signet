/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Form inputs, with their labels and their error messages.
 *
 * Every field takes its error from the same place: the map of field paths the admin
 * API returns when a request fails validation. That is what lets the server own the
 * rules - a length limit, a URL format, the fact that a public client may not hold a
 * secret - and the form show them against the right input without restating any of
 * them in the browser.
 *
 * Each field follows Mere's contract: a label, an optional hint, one control and
 * an optional error, in that order. The label names the control with `for`, and
 * the hint and the error are linked with `aria-describedby`; an error also marks
 * the control `aria-invalid`, which is the attribute Mere styles, so the look and
 * what a screen reader hears cannot disagree.
 *
 * Nothing here is sized for a phone by hand. Mere's touch density makes inputs
 * 44px tall and 16px, the size below which a mobile browser zooms a focused field.
 *
 * Author: John Grimes
 */

import { useId } from "react";

import { ErrorAlert, InfoAlert, Panel } from "./layout.js";
import { describeError } from "../api/errors.js";

import type { ReactNode } from "react";

/** The ids and validity a {@link FieldFrame} hands to its control. */
interface FieldFrameIds {
  readonly id: string;
  readonly describedBy: string | undefined;
  readonly invalid: boolean;
}

interface FieldFrameProps {
  readonly label: string;
  /** A sentence explaining what the value is for, where it is not obvious. */
  readonly hint?: ReactNode;
  readonly error?: string | undefined;
  /** Receives the ids to attach to the control. */
  readonly children: (ids: FieldFrameIds) => ReactNode;
}

/**
 * The wiring shared by every string-valued control: identity, state, ARIA
 * linkage and the change handler.
 *
 * In one place so the text, textarea and select controls cannot drift apart in
 * how they link themselves to their frame and report validity to a screen
 * reader.
 */
function stringControlProps(
  frame: FieldFrameIds,
  value: string,
  onChange: (value: string) => void,
  disabled: boolean | undefined,
) {
  return {
    id: frame.id,
    value,
    disabled,
    "aria-invalid": frame.invalid ? true : undefined,
    "aria-describedby": frame.describedBy,
    onChange: (event: {
      readonly currentTarget: { readonly value: string };
    }): void => {
      onChange(event.currentTarget.value);
    },
  };
}

/**
 * The ids of a field's hint and error, and the `aria-describedby` that links them.
 *
 * @param id - The field's own id.
 * @param hint - The hint, if the field has one.
 * @param error - The error, if the field has one.
 * @returns The two ids, and the space-separated list of those in use.
 */
function describedIds(id: string, hint: ReactNode, error: string | undefined) {
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy =
    [
      hint === undefined ? undefined : hintId,
      error === undefined ? undefined : errorId,
    ]
      .filter((value) => value !== undefined)
      .join(" ") || undefined;
  return { hintId, errorId, describedBy };
}

/**
 * The label, hint and error around any single control, in Mere's order.
 *
 * @returns A Mere field.
 */
function FieldFrame({
  label,
  hint,
  error,
  children,
}: Readonly<FieldFrameProps>) {
  const id = useId();
  const { hintId, errorId, describedBy } = describedIds(id, hint, error);

  return (
    <div className="mere-field">
      <label className="mere-label" htmlFor={id}>
        {label}
      </label>
      {hint === undefined ? null : (
        <p className="mere-hint" id={hintId}>
          {hint}
        </p>
      )}
      {children({ id, describedBy, invalid: error !== undefined })}
      {error === undefined ? null : (
        <p className="mere-error" id={errorId}>
          {error}
        </p>
      )}
    </div>
  );
}

interface TextFieldProps {
  readonly label: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly hint?: ReactNode;
  readonly error?: string | undefined;
  readonly type?: "text" | "password" | "email" | "url" | "number";
  readonly placeholder?: string;
  readonly required?: boolean;
  readonly autoComplete?: string;
  readonly disabled?: boolean;
}

/** A single-line text input. */
export function TextField({
  label,
  value,
  onChange,
  hint,
  error,
  type = "text",
  placeholder,
  required,
  autoComplete,
  disabled,
}: Readonly<TextFieldProps>) {
  return (
    <FieldFrame label={label} hint={hint} error={error}>
      {(frame) => (
        <input
          {...stringControlProps(frame, value, onChange, disabled)}
          type={type}
          className="mere-input"
          placeholder={placeholder}
          required={required}
          autoComplete={autoComplete}
        />
      )}
    </FieldFrame>
  );
}

interface TextAreaFieldProps {
  readonly label: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly hint?: ReactNode;
  readonly error?: string | undefined;
  readonly rows?: number;
  readonly monospace?: boolean;
  readonly disabled?: boolean | undefined;
}

/** A multi-line text input. */
export function TextAreaField({
  label,
  value,
  onChange,
  hint,
  error,
  rows = 4,
  monospace,
  disabled,
}: Readonly<TextAreaFieldProps>) {
  return (
    <FieldFrame label={label} hint={hint} error={error}>
      {(frame) => (
        <textarea
          {...stringControlProps(frame, value, onChange, disabled)}
          rows={rows}
          className={
            monospace === true ? "mere-textarea signet-mono" : "mere-textarea"
          }
        />
      )}
    </FieldFrame>
  );
}

interface SelectFieldProps {
  readonly label: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
  readonly hint?: ReactNode;
  readonly error?: string | undefined;
  readonly disabled?: boolean;
}

/** A choice from a closed set. */
export function SelectField({
  label,
  value,
  onChange,
  options,
  hint,
  error,
  disabled,
}: Readonly<SelectFieldProps>) {
  return (
    <FieldFrame label={label} hint={hint} error={error}>
      {(frame) => (
        <select
          {...stringControlProps(frame, value, onChange, disabled)}
          className="mere-select"
        >
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      )}
    </FieldFrame>
  );
}

interface CheckboxFieldProps {
  readonly label: string;
  readonly checked: boolean;
  readonly onChange: (checked: boolean) => void;
  readonly hint?: ReactNode;
  readonly disabled?: boolean;
}

/**
 * A single flag.
 *
 * Laid out with the control before the label, unlike the text inputs, because a
 * column of checkboxes reads as a list when the boxes align.
 *
 * The label wraps the box, as Mere's check does, so the text is the target. The
 * hint sits outside the label, indented to the label's text, because a paragraph
 * of explanation is not part of the control's accessible name.
 *
 * @returns A Mere checkbox in its check label, with the hint below.
 */
export function CheckboxField({
  label,
  checked,
  onChange,
  hint,
  disabled,
}: Readonly<CheckboxFieldProps>) {
  const id = useId();
  const hintId = `${id}-hint`;

  return (
    <div className="mere-field">
      <label className="mere-check">
        <input
          type="checkbox"
          className="mere-checkbox"
          checked={checked}
          disabled={disabled}
          aria-describedby={hint === undefined ? undefined : hintId}
          onChange={(event) => {
            onChange(event.currentTarget.checked);
          }}
        />
        {label}
      </label>
      {hint === undefined ? null : (
        <p className="mere-hint signet-check-hint" id={hintId}>
          {hint}
        </p>
      )}
    </div>
  );
}

interface RadioFieldProps {
  readonly label: string;
  /** Groups the radios, so the browser lets only one be chosen. */
  readonly name: string;
  /** The chosen option, or empty for none yet. */
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
    readonly description?: string;
  }[];
  readonly hint?: ReactNode;
  readonly error?: string | undefined;
  readonly required?: boolean;
  readonly disabled?: boolean;
}

/**
 * A choice from a short closed set, where each option needs explaining.
 *
 * Radios rather than a select when the options carry a sentence each and none of
 * them is a safe default: a select always shows a value, so a choice that has to be
 * made deliberately would look as if it had already been made. With `required` and
 * nothing chosen, the browser refuses the form until one is picked.
 *
 * Each option's label wraps its radio, as `CheckboxField` does, so the whole row is
 * the tap target. The group is a fieldset named by its legend, which is what Mere
 * asks of a group of radios.
 *
 * @returns A Mere field holding one radio per option.
 */
export function RadioField({
  label,
  name,
  value,
  onChange,
  options,
  hint,
  error,
  required,
  disabled,
}: Readonly<RadioFieldProps>) {
  const id = useId();
  const { hintId, errorId, describedBy } = describedIds(id, hint, error);

  return (
    <fieldset className="mere-field" aria-describedby={describedBy}>
      <legend className="mere-label">{label}</legend>
      {hint === undefined ? null : (
        <p className="mere-hint" id={hintId}>
          {hint}
        </p>
      )}
      {options.map((option) => (
        <label key={option.value} className="mere-check signet-check-option">
          <input
            type="radio"
            className="mere-radio"
            name={name}
            value={option.value}
            checked={value === option.value}
            required={required}
            disabled={disabled}
            onChange={() => {
              onChange(option.value);
            }}
          />
          <span className="signet-option-text">
            <span>{option.label}</span>
            {option.description === undefined ? null : (
              <span className="mere-hint">{option.description}</span>
            )}
          </span>
        </label>
      ))}
      {error === undefined ? null : (
        <p className="mere-error" id={errorId}>
          {error}
        </p>
      )}
    </fieldset>
  );
}

interface ListFieldProps {
  readonly label: string;
  /** One entry per line, as the operator types them. */
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly hint?: ReactNode;
  readonly error?: string | undefined;
  readonly rows?: number;
  readonly disabled?: boolean;
}

/**
 * A list of values, one per line.
 *
 * A textarea rather than a repeating row of inputs, because these lists - redirect
 * URIs, allowed scopes - are usually pasted from somewhere else, and pasting five
 * lines into five separate inputs is worse than editing text. The parsing lives in
 * `../forms/lists.js`, where it is tested.
 */
export function ListField({
  label,
  value,
  onChange,
  hint,
  error,
  rows = 3,
  disabled,
}: Readonly<ListFieldProps>) {
  return (
    <TextAreaField
      label={label}
      value={value}
      onChange={onChange}
      hint={hint}
      error={error}
      rows={rows}
      disabled={disabled}
      monospace
    />
  );
}

interface FormFooterProps {
  /** The mutation's failure, if it failed. */
  readonly error: unknown;
  /** Field-level issues, already rendered beside their inputs. */
  readonly issues: Readonly<Record<string, string>>;
  readonly pending: boolean;
  readonly submitLabel: string;
  /** Omit for a form that has nothing to cancel back to. */
  readonly onCancel?: () => void;
  readonly disabled?: boolean;
}

/**
 * The bottom of a form: what went wrong, and the two things to do about it.
 *
 * The general error is shown only when there are no field-level issues. When there
 * are, they are already beside the inputs that caused them, and repeating "that
 * request is not valid" above the button says nothing the reader cannot see.
 */
export function FormFooter({
  error,
  issues,
  pending,
  submitLabel,
  onCancel,
  disabled,
}: Readonly<FormFooterProps>) {
  const showGeneral = error !== null && Object.keys(issues).length === 0;

  return (
    <>
      {showGeneral ? <ErrorAlert message={describeError(error)} /> : null}
      <div className="mere-row">
        <SubmitButton pending={pending} disabled={disabled}>
          {submitLabel}
        </SubmitButton>
        {onCancel === undefined ? null : (
          <button type="button" className="mere-btn" onClick={onCancel}>
            Cancel
          </button>
        )}
      </div>
    </>
  );
}

/**
 * The sentence every patch form ends its description with.
 *
 * Appended by {@link PatchForm} rather than written at each call site, so the forms
 * that behave this way cannot end up describing themselves differently.
 */
const PATCH_FORM_NOTE =
  "Only the fields you change are sent, so saving with nothing changed writes nothing. A value the API refuses is reported under the field that caused it.";

/**
 * A panel holding a form that sends a patch.
 *
 * The guard lives here rather than in each page: `onSave` is not called when there is
 * nothing to send, so no form built this way can post an empty patch. Pair it with
 * {@link SaveRow}, which says the same thing to the operator before they press
 * anything - the disabled button is a hint, this is the rule.
 *
 * The description is what this particular form decides, and {@link PATCH_FORM_NOTE}
 * is appended to it; a form with nothing extra to say passes none.
 */
export function PatchForm({
  title,
  description,
  hasChanges,
  onSave,
  children,
}: Readonly<{
  readonly title: string;
  readonly description?: string | undefined;
  readonly hasChanges: boolean;
  readonly onSave: () => void;
  readonly children: ReactNode;
}>) {
  return (
    <Panel
      title={title}
      description={
        description === undefined
          ? PATCH_FORM_NOTE
          : `${description} ${PATCH_FORM_NOTE}`
      }
    >
      <form
        className="mere-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (hasChanges) {
            onSave();
          }
        }}
      >
        {children}
      </form>
    </Panel>
  );
}

/**
 * What a patch form says after a save: what went wrong, or that it worked.
 *
 * The general error is shown only when there are no field-level issues, for the same
 * reason {@link FormFooter} does it: when there are, they are already beside the
 * inputs that caused them, and repeating "that request is not valid" above the button
 * says nothing the reader cannot see.
 *
 * Silence is not an option either way - every operation reports its own outcome - so
 * this is one component rather than the same pair of conditionals in every form.
 */
export function SaveOutcome({
  error,
  issues,
  isSuccess,
  saved,
}: Readonly<{
  readonly error: unknown;
  /** The field-level issues already rendered against their inputs. */
  readonly issues: Readonly<Record<string, string>>;
  readonly isSuccess: boolean;
  /** What to say on success, naming the thing that was saved. */
  readonly saved: string;
}>) {
  return (
    <>
      {error !== null && Object.keys(issues).length === 0 ? (
        <ErrorAlert message={describeError(error)} />
      ) : null}
      {isSuccess ? <InfoAlert>{saved}</InfoAlert> : null}
    </>
  );
}

/**
 * The save button of a patch form, with the reason it is disabled beside it.
 *
 * A save with nothing changed must send nothing: the admin API accepts an empty patch
 * and records an audit event naming no fields, which is a write nobody asked for and
 * nobody can undo. Disabling the button is how that becomes visible before it is
 * pressed - silence would leave the operator pressing a button that does nothing.
 *
 * {@link PatchForm} guards the submit on the same condition, so a form built from the
 * two cannot send an empty patch even if the button is reached another way.
 *
 * `disabledReason` overrides what is said when there is a reason other than an
 * unedited form - a field the form itself refuses, which would otherwise be reported
 * as "Nothing has changed." to somebody who had just typed something.
 */
export function SaveRow({
  label,
  hasChanges,
  pending,
  disabledReason,
}: Readonly<{
  readonly label: string;
  readonly hasChanges: boolean;
  readonly pending: boolean;
  readonly disabledReason?: string | undefined;
}>) {
  return (
    <div className="mere-row">
      <SubmitButton pending={pending} disabled={!hasChanges}>
        {label}
      </SubmitButton>
      {hasChanges ? null : (
        <span className="mere-hint">
          {disabledReason ?? "Nothing has changed."}
        </span>
      )}
    </div>
  );
}

/**
 * A submit button that shows progress and cannot be pressed twice.
 *
 * `aria-busy` is what makes Mere draw its spinner; `disabled` is what stops a
 * second press while the first is in flight.
 *
 * @returns The form's primary button.
 */
export function SubmitButton({
  children,
  pending,
  disabled,
}: Readonly<{
  readonly children: ReactNode;
  readonly pending?: boolean | undefined;
  readonly disabled?: boolean | undefined;
}>) {
  return (
    <button
      type="submit"
      className="mere-btn mere-btn-primary"
      disabled={pending === true || disabled === true}
      aria-busy={pending === true ? true : undefined}
    >
      {children}
    </button>
  );
}
