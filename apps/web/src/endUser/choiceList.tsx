/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * A list of things to pick one of.
 *
 * Both interaction pages offer a list of buttons - personas to continue as, and patients
 * to choose between - and they are the same control: a menu whose entries are actions
 * rather than links, because choosing one advances a flow rather than navigating.
 *
 * Buttons rather than a select, because the list is short, the choice is consequential,
 * and a select hides the options until it is opened.
 *
 * Mere has no in-page list of choices - its menu is a popup of actions - so this is
 * composed in `./endUser.css`: each entry a full-width button at least a control
 * tall, which is the 44px a thumb needs with touch. The detail beside the label is
 * an identifier - one word with nothing in it to break at - so it may break
 * anywhere, and wraps below the label rather than widening the panel it sits in.
 *
 * Author: John Grimes
 */

import type { ReactNode } from "react";

/** One thing that can be picked. */
export interface Choice {
  /** Distinguishes the entry, and is what is passed back when it is chosen. */
  readonly value: string;
  readonly label: string;
  /** Shown beside the label, in a monospace face. Usually an identifier. */
  readonly detail?: string | null;
}

interface ChoiceListProps {
  readonly choices: readonly Choice[];
  readonly disabled: boolean;
  readonly onChoose: (value: string) => void;
  /** Rendered above the list, where it needs explaining. */
  readonly children?: ReactNode;
}

/** A list of choices, each a button. */
export function ChoiceList({
  choices,
  disabled,
  onChoose,
  children,
}: Readonly<ChoiceListProps>) {
  if (choices.length === 0) {
    return null;
  }

  return (
    <div className="mere-stack">
      {children}
      <ul className="signet-list">
        {choices.map((choice) => (
          <li key={choice.value}>
            <button
              type="button"
              className="signet-pressable signet-choice"
              disabled={disabled}
              onClick={() => {
                onChoose(choice.value);
              }}
            >
              {choice.label}
              {choice.detail === undefined || choice.detail === null ? null : (
                <code className="signet-choice-detail">{choice.detail}</code>
              )}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
