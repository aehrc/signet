/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A claim or context rule's fields: a condition, and what to emit.
 *
 * The emitted claims are key/value rows with a variable inserter beside each value,
 * which is the single most useful thing in the builder - nobody should have to remember
 * whether it is `context.patient` or `launch.patient`, and the answer is not guessable.
 *
 * Values are edited as text and stored as text. A policy may emit a number, a boolean or
 * an array, and the code view is where those are written: a key/value row that tried to
 * offer a type picker would be a worse editor for the common case, which is a template
 * string. A value that is already a non-string is shown read-only, with a note, rather
 * than being stringified into something different.
 *
 * The value input and the inserter beside it are raw elements rather than a `TextField`,
 * because the pair shares one row and a caret position. They take Mere's control
 * classes, so they are sized like every other control - at 16px on a phone, which does
 * not zoom into them.
 *
 * Author: John Grimes
 */

import { useState } from "react";

import { conditionOptions } from "./rules.js";
import { insertVariable, variablesFor } from "./variables.js";
import { WarningAlert } from "./warningAlert.js";
import { SelectField, TextField } from "../components/fields.js";

import type { ConditionKind } from "./rules.js";
import type { TemplateVariable } from "./variables.js";
import type {
  ClaimRule,
  ContextRule,
  EndpointKind,
  RuleCondition,
} from "@signet/core";

/** A rule that emits claims. Both kinds have `emit`; only one has a condition. */
type EmittingRule = ClaimRule | ContextRule;

interface ClaimRuleFieldsProps {
  readonly rule: EmittingRule;
  /**
   * The endpoint's kind. An OAuth endpoint has no launch context, so neither the
   * context condition nor the context variables are offered there.
   */
  readonly kind: EndpointKind;
  readonly disabled: boolean;
  /** Context rules may omit their condition entirely, and usually do. */
  readonly withCondition: boolean;
  readonly onChange: (rule: EmittingRule) => void;
}

/** Which of the offered shapes a condition is, or undefined for one that is none. */
function conditionKind(
  condition: RuleCondition | undefined,
): ConditionKind | undefined {
  if (condition === undefined || condition.always === true) {
    return "always";
  }
  if (condition.hasUser === true) {
    return "hasUser";
  }
  if (condition.hasUser === false) {
    return "noUser";
  }
  if (condition.scope !== undefined) {
    return "scope";
  }
  if (condition.context !== undefined) {
    return "context";
  }
  return undefined;
}

/** The fields of one claim or context rule. */
export function ClaimRuleFields({
  rule,
  kind,
  disabled,
  withCondition,
  onChange,
}: Readonly<ClaimRuleFieldsProps>) {
  const condition = "when" in rule ? rule.when : undefined;
  const shape = conditionKind(condition);

  return (
    <>
      {withCondition ? (
        shape === undefined ? (
          <WarningAlert>
            This rule&apos;s condition combines fields the builder does not
            offer. Edit it in the code view; nothing here will change it.
          </WarningAlert>
        ) : (
          <>
            <SelectField
              label="When"
              value={shape}
              disabled={disabled}
              options={conditionOptions(kind)}
              onChange={(next) => {
                onChange({
                  ...rule,
                  when: conditionFor(next as ConditionKind, condition, kind),
                });
              }}
            />
            {shape === "scope" ? (
              <TextField
                label={kind === "smart" ? "Scope pattern" : "Scope"}
                value={condition?.scope ?? ""}
                disabled={disabled}
                hint={
                  kind === "smart"
                    ? "At least one granted scope must fall within this pattern, e.g. patient/*.rs."
                    : "This exact scope must have been granted, e.g. orders:read."
                }
                onChange={(scope) => {
                  onChange({ ...rule, when: { scope } });
                }}
              />
            ) : null}
            {shape === "context" ? (
              <TextField
                label="Launch context keys"
                value={(condition?.context ?? []).join(" ")}
                disabled={disabled}
                hint="Space-separated. All of them must be present and non-empty, e.g. patient encounter."
                onChange={(text) => {
                  const keys = text
                    .split(/\s+/)
                    .filter((key) => key.length > 0) as NonNullable<
                    RuleCondition["context"]
                  >;
                  onChange({
                    ...rule,
                    when: { context: keys },
                  });
                }}
              />
            ) : null}
          </>
        )
      ) : null}

      <EmitRows
        emit={rule.emit}
        variables={variablesFor(kind)}
        disabled={disabled}
        onChange={(emit) => {
          onChange({ ...rule, emit } as EmittingRule);
        }}
      />
    </>
  );
}

/** Builds the condition for a chosen shape, keeping what still applies. */
function conditionFor(
  shape: ConditionKind,
  previous: RuleCondition | undefined,
  kind: EndpointKind,
): RuleCondition {
  switch (shape) {
    case "always": {
      return { always: true };
    }
    case "hasUser": {
      return { hasUser: true };
    }
    case "noUser": {
      return { hasUser: false };
    }
    case "scope": {
      // A SMART pattern to start from; on an OAuth endpoint the scope is named.
      return {
        scope: previous?.scope ?? (kind === "smart" ? "patient/*.rs" : ""),
      };
    }
    case "context": {
      return { context: previous?.context ?? ["patient"] };
    }
  }
}

interface EmitRowsProps {
  readonly emit: Readonly<Record<string, unknown>>;
  /** What the inserter beside each value offers. */
  readonly variables: readonly TemplateVariable[];
  readonly disabled: boolean;
  readonly onChange: (emit: Readonly<Record<string, unknown>>) => void;
}

/** The claims a rule emits, as editable rows. */
function EmitRows({
  emit,
  variables,
  disabled,
  onChange,
}: Readonly<EmitRowsProps>) {
  const [newName, setNewName] = useState("");
  const entries = Object.entries(emit);

  return (
    <fieldset className="mere-field signet-emits">
      <legend className="mere-label">Emits</legend>

      {entries.length === 0 ? (
        <p className="mere-hint">
          Nothing yet. A rule that emits nothing has no effect.
        </p>
      ) : (
        <ul className="signet-plain-list signet-rule-list">
          {entries.map(([name, value]) => (
            <li key={name} className="signet-emit-row">
              <code>{name}</code>
              <div className="signet-emit-value">
                {typeof value === "string" ? (
                  <ValueField
                    name={name}
                    value={value}
                    variables={variables}
                    disabled={disabled}
                    onChange={(next) => {
                      onChange({ ...emit, [name]: next });
                    }}
                  />
                ) : (
                  <p>
                    <code className="signet-chip">{JSON.stringify(value)}</code>{" "}
                    <span className="signet-warning">
                      - not a string; edit in the code view
                    </span>
                  </p>
                )}
              </div>
              {disabled ? null : (
                <button
                  type="button"
                  className="mere-btn mere-btn-quiet mere-btn-sm"
                  onClick={() => {
                    const { [name]: _dropped, ...rest } = emit;
                    onChange(rest);
                  }}
                >
                  Remove
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      {disabled ? null : (
        <div className="signet-add-claim">
          <TextField
            label="Add a claim"
            value={newName}
            onChange={setNewName}
            hint="The claim name as it appears in the token."
          />
          <button
            type="button"
            className="mere-btn"
            disabled={newName.trim().length === 0}
            onClick={() => {
              onChange({ ...emit, [newName.trim()]: "" });
              setNewName("");
            }}
          >
            Add
          </button>
        </div>
      )}
    </fieldset>
  );
}

interface ValueFieldProps {
  readonly name: string;
  readonly value: string;
  readonly variables: readonly TemplateVariable[];
  readonly disabled: boolean;
  readonly onChange: (value: string) => void;
}

/** One claim's value, with the variable inserter beside it. */
function ValueField({
  name,
  value,
  variables,
  disabled,
  onChange,
}: Readonly<ValueFieldProps>) {
  const [caret, setCaret] = useState(value.length);

  return (
    <div className="signet-value-field">
      <label>
        <span className="mere-visually-hidden">{`Value for ${name}`}</span>
        <input
          type="text"
          className="mere-input signet-mono"
          value={value}
          disabled={disabled}
          onChange={(event) => {
            setCaret(event.currentTarget.selectionStart ?? value.length);
            onChange(event.currentTarget.value);
          }}
          onSelect={(event) => {
            setCaret(event.currentTarget.selectionStart ?? value.length);
          }}
        />
      </label>
      {disabled ? null : (
        <select
          className="mere-select signet-inserter"
          aria-label={`Insert a variable into ${name}`}
          value=""
          onChange={(event) => {
            const path = event.currentTarget.value;
            if (path.length > 0) {
              onChange(insertVariable(value, path, caret));
            }
          }}
        >
          <option value="">Insert…</option>
          {variables.map((variable) => (
            <option
              key={variable.path}
              value={variable.path}
              title={variable.description}
            >
              {variable.path}
            </option>
          ))}
        </select>
      )}
    </div>
  );
}
