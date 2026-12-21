/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The code view: the document as text, highlighted, with its errors in place.
 *
 * A textarea with the highlighted text rendered behind it, rather than a
 * contenteditable or an editor library. That keeps every behaviour the browser already
 * has - selection, undo, paste, a sane mobile keyboard - and costs one alignment
 * constraint: the two layers must use the same font, size and whitespace handling, which
 * is why both carry `signet-code-layer`. The colours each token kind takes, and why,
 * are with that class in `policy.css`.
 *
 * Validation runs on every change and is shown rather than enforced: an operator midway
 * through typing a rule has invalid text, and refusing to let them continue would be
 * absurd. The Save button is what the invalid state disables.
 *
 * Author: John Grimes
 */

import { useId, useMemo } from "react";

import { lineForPath, tokenise } from "./highlight.js";

import type { DocumentIssue } from "./document.js";
import type { TokenKind } from "./highlight.js";

/** The class each token kind is coloured by. Plain text takes the editor's own colour. */
const TOKEN_CLASSES: Readonly<Record<TokenKind, string | undefined>> = {
  key: "signet-token-key",
  string: "signet-token-string",
  template: "signet-token-template",
  number: "signet-token-number",
  keyword: "signet-token-keyword",
  punctuation: "signet-token-punctuation",
  plain: undefined,
};

interface CodeEditorProps {
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly issues: readonly DocumentIssue[];
  readonly disabled?: boolean;
}

/** The document as editable, highlighted text. */
export function CodeEditor({
  value,
  onChange,
  issues,
  disabled,
}: Readonly<CodeEditorProps>) {
  const tokens = useMemo(() => tokenise(value), [value]);
  const issuesId = useId();
  const invalid = issues.length > 0;

  return (
    <div className="mere-field">
      <div className="signet-code-editor">
        <pre aria-hidden="true" className="signet-code-layer">
          {tokens.map((token, index) => (
            <span
              // Position is the identity here: tokens have no other, and the list is
              // rebuilt wholesale on every keystroke.
              key={`${String(index)}-${token.kind}`}
              className={TOKEN_CLASSES[token.kind]}
            >
              {token.text}
            </span>
          ))}
        </pre>
        <textarea
          className="signet-code-layer"
          aria-label="Policy document"
          aria-invalid={invalid}
          aria-describedby={invalid ? issuesId : undefined}
          spellCheck={false}
          value={value}
          disabled={disabled}
          onChange={(event) => {
            onChange(event.currentTarget.value);
          }}
        />
      </div>

      {invalid ? (
        <ul
          className="signet-plain-list"
          id={issuesId}
          aria-label="Policy problems"
        >
          {issues.map((issue) => {
            const line = lineForPath(value, issue.path);
            return (
              <li key={`${issue.path}-${issue.message}`} className="mere-error">
                <code>
                  {issue.path === "" ? "document" : issue.path}
                  {line === undefined ? "" : ` (line ${String(line)})`}
                </code>{" "}
                {issue.message}
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}
