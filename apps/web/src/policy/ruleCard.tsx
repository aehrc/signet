/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The frame around one rule.
 *
 * Collapsed by default: a policy of any size is unreadable as a stack of open
 * forms, so until it is expanded a rule is its position and a one-line summary of
 * what it does. That is also what makes reordering usable - a list's order fits on
 * one screen, rather than one card per screenful.
 *
 * Carries the four things every rule has regardless of kind: its position in the
 * list, a way to move it, a switch that disables it without deleting it, and a
 * description.
 *
 * The move buttons are buttons rather than a drag handle. Dragging is nicer with a mouse
 * and unusable without one, and reordering a policy rule is a decision with
 * consequences - a keyboard-reachable pair of buttons is both accessible and harder to
 * do by accident. They are icon-only, so each carries its name as a label and a tooltip.
 *
 * The summary is cut to one line on a desktop, where a list meant to be scanned should
 * stay tight, and wraps on a phone, where the cut would leave every rule reading
 * "Allow user/*.cr…". See `.signet-rule-line` in `policy.css`.
 *
 * Author: John Grimes
 */

import {
  ArrowDownIcon,
  ArrowUpIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  Trash2Icon,
} from "lucide-react";

import { moveRule, removeRule, replaceRule, setRuleEnabled } from "./rules.js";
import { CheckboxField, TextField } from "../components/fields.js";
import { IconButton } from "../components/iconButton.js";
import { ruleDescriptionHint } from "../formatting/endpointKind.js";

import type { AnyRule, RuleList } from "./rules.js";
import type { EndpointKind, PolicyDocument } from "@signet/core";
import type { ReactNode } from "react";

interface RuleCardProps {
  readonly list: RuleList;
  /** The endpoint's kind, which decides who reads the rule's description. */
  readonly kind: EndpointKind;
  readonly document: PolicyDocument;
  readonly rule: AnyRule;
  /** One-based position, shown because order decides outcomes. */
  readonly position: number;
  readonly total: number;
  /** What the rule does, in one line. All the card shows until expanded. */
  readonly summary: string;
  readonly enabled: boolean;
  readonly disabled: boolean;
  readonly expanded: boolean;
  readonly onToggle: () => void;
  readonly onChange: (document: PolicyDocument) => void;
  readonly children: ReactNode;
}

/** One rule, collapsed to its summary until expanded for editing. */
export function RuleCard({
  list,
  kind,
  document,
  rule,
  position,
  total,
  summary,
  enabled,
  disabled,
  expanded,
  onToggle,
  onChange,
  children,
}: Readonly<RuleCardProps>) {
  const id = rule.id ?? "";

  return (
    <div className={enabled ? "signet-rule" : "signet-rule signet-rule-off"}>
      <div className="signet-rule-header">
        <button
          type="button"
          className="signet-pressable signet-rule-toggle"
          aria-expanded={expanded}
          title={id}
          onClick={onToggle}
        >
          <span className="mere-badge">{position}</span>
          <span className="signet-rule-summary">
            {/* `data-prose` on both, because both are sentences addressed to the
                reader and neither can be a `p`: a button's content model admits
                phrasing content only. It is what puts them inside the 16px floor
                the responsive suite measures. */}
            <span data-prose className="signet-rule-line">
              {summary}
            </span>
            {rule.description === undefined || expanded ? null : (
              <span data-prose className="signet-rule-line signet-muted">
                {rule.description}
              </span>
            )}
          </span>
          {enabled ? null : <span className="mere-badge">off</span>}
          {expanded ? (
            <ChevronUpIcon className="mere-icon" />
          ) : (
            <ChevronDownIcon className="mere-icon" />
          )}
        </button>

        {disabled ? null : (
          <div className="mere-row">
            <IconButton
              label="Move earlier"
              icon={<ArrowUpIcon className="mere-icon" />}
              disabled={position === 1}
              onClick={() => {
                onChange(moveRule(document, list, id, -1));
              }}
            />
            <IconButton
              label="Move later"
              icon={<ArrowDownIcon className="mere-icon" />}
              disabled={position === total}
              onClick={() => {
                onChange(moveRule(document, list, id, 1));
              }}
            />
            <IconButton
              label="Delete rule"
              icon={<Trash2Icon className="mere-icon" />}
              onClick={() => {
                onChange(removeRule(document, list, id));
              }}
            />
          </div>
        )}
      </div>

      {expanded ? (
        <div className="mere-stack">
          <p className="mere-hint">
            <code>{id}</code>
          </p>

          {children}

          <TextField
            label="Description"
            value={rule.description ?? ""}
            disabled={disabled}
            hint={ruleDescriptionHint(kind, list)}
            onChange={(value) => {
              const next =
                value.trim().length === 0
                  ? withoutDescription(rule)
                  : { ...rule, description: value };
              onChange(replaceRule(document, list, id, next));
            }}
          />

          <CheckboxField
            label="Enabled"
            checked={enabled}
            disabled={disabled}
            hint="A disabled rule stays in the policy and is skipped. Useful for turning something off to see what changes, without losing it."
            onChange={(checked) => {
              onChange(setRuleEnabled(document, list, id, checked));
            }}
          />
        </div>
      ) : null}
    </div>
  );
}

/**
 * Drops an emptied description rather than storing `""`.
 *
 * An empty string in the code view is something a reader has to decide to ignore.
 */
function withoutDescription(rule: AnyRule): AnyRule {
  const { description: _dropped, ...rest } = rule;
  return rest;
}
