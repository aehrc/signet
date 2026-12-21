/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A scope pattern, as three controls rather than a string.
 *
 * The permission checkboxes are the reason this exists: a pattern's suffix must read in
 * `cruds` order, and the difference between `.rs` and `.cruds` is the difference between
 * a read-only policy and one that permits deletion. Five labelled boxes say that; a text
 * field says `patient/*.rs` and hopes.
 *
 * A pattern the pickers cannot represent - one carrying search parameters, or a
 * non-resource scope like `openid` - falls back to a plain text field, so the builder
 * never rewrites a value it did not fully parse.
 *
 * The five boxes stay five boxes on a phone. They wrap onto as many rows as they need,
 * each at the touch size Mere gives a checkbox's label, because the alternative - hiding them behind the
 * text field they exist to replace - would take the difference between `.rs` and
 * `.cruds` away from exactly the reader least able to check it.
 *
 * Author: John Grimes
 */

import { PERMISSION_ORDER } from "@signet/core";
import { useId } from "react";

import {
  COMMON_RESOURCE_TYPES,
  formatPattern,
  patternDraft,
  PERMISSION_LABELS,
  withPermission,
} from "./patterns.js";
import { SelectField, TextField } from "../components/fields.js";

import type { EndpointKind } from "@signet/core";
import type { ReactNode } from "react";

interface PatternFieldProps {
  readonly label: string;
  readonly hint?: ReactNode;
  readonly value: string;
  /**
   * The endpoint's kind. On an OAuth endpoint every scope is an opaque string
   * matched exactly, so there is no pattern to pick and the field is plain text.
   */
  readonly kind: EndpointKind;
  readonly onChange: (pattern: string) => void;
  readonly disabled: boolean;
}

/** The pattern editor. */
export function PatternField({
  label,
  hint,
  value,
  kind,
  onChange,
  disabled,
}: Readonly<PatternFieldProps>) {
  const hintId = useId();

  if (kind === "oauth") {
    return (
      <TextField
        label={label}
        value={value}
        onChange={onChange}
        disabled={disabled}
        placeholder="orders:read"
        required
        hint="One scope, exactly as an app requests it - matched by equality, never as a pattern."
      />
    );
  }

  const draft = patternDraft(value);

  if (draft === undefined) {
    return (
      <TextField
        label={label}
        value={value}
        onChange={onChange}
        disabled={disabled}
        hint={
          <>
            Matched by exact equality rather than as a pattern - `openid`,
            `launch/patient` and `offline_access` are named, not matched. Edit
            it as text.
          </>
        }
      />
    );
  }

  return (
    <fieldset
      className="signet-pattern"
      aria-describedby={hint === undefined ? undefined : hintId}
    >
      <legend className="mere-label">{label}</legend>
      {hint === undefined ? null : (
        <p className="mere-hint" id={hintId}>
          {hint}
        </p>
      )}

      <div className="signet-field-pair">
        <SelectField
          label="Context"
          value={draft.context}
          disabled={disabled}
          options={[
            { value: "patient", label: "patient - a patient's record" },
            { value: "user", label: "user - everything the user may see" },
            { value: "system", label: "system - a backend service" },
            { value: "*", label: "* - any context" },
          ]}
          onChange={(context) => {
            onChange(
              formatPattern({
                ...draft,
                context: context as typeof draft.context,
              }),
            );
          }}
        />
        <TextField
          label="Resource type"
          value={draft.resourceType}
          disabled={disabled}
          hint="A FHIR resource type, or * for every type."
          onChange={(resourceType) => {
            onChange(formatPattern({ ...draft, resourceType }));
          }}
        />
      </div>

      <fieldset className="mere-field">
        <legend className="mere-label">Permissions</legend>
        <div className="signet-check-row">
          {PERMISSION_ORDER.map((permission) => (
            <label key={permission} className="mere-check">
              <input
                type="checkbox"
                className="mere-checkbox"
                disabled={disabled}
                checked={draft.permissions.includes(permission)}
                onChange={(event) => {
                  onChange(
                    formatPattern(
                      withPermission(
                        draft,
                        permission,
                        event.currentTarget.checked,
                      ),
                    ),
                  );
                }}
              />
              <span>
                <code>{permission}</code> {PERMISSION_LABELS[permission]}
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      {/* The pattern as it will be stored. It may break between any two
          characters because it is one word with nothing in it to break at, and
          a long resource type would otherwise put it past the edge of the panel. */}
      <p className="mere-hint signet-mono signet-chip">{value}</p>

      {/* A datalist rather than a select: FHIR has around 150 resource types, and
          the field accepts anything the grammar does. */}
      <datalist id="signet-resource-types">
        {COMMON_RESOURCE_TYPES.map((type) => (
          <option key={type} value={type} />
        ))}
      </datalist>
    </fieldset>
  );
}
