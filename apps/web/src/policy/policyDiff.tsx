/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The diff shown before saving.
 *
 * Rendered from `./diff.js`, which does the work. Long runs of unchanged lines are
 * elided, because a policy document is long enough that three changed lines otherwise
 * arrive buried in ninety identical ones.
 *
 * Colour is not the only signal: each line carries `+` or `-`, so the diff is readable
 * without relying on the reader distinguishing red from green.
 *
 * Author: John Grimes
 */

import { diffLines, diffSummary, withoutUnchangedRuns } from "./diff.js";
import { countOf } from "../formatting/values.js";

interface PolicyDiffProps {
  /** The version currently published, formatted. */
  readonly before: string;
  /** The version about to be saved, formatted. */
  readonly after: string;
}

/** The class each kind of line is coloured by. */
const CHANGE_CLASSES = {
  added: "signet-diff-line signet-diff-added",
  removed: "signet-diff-line signet-diff-removed",
  kept: "signet-diff-line signet-diff-kept",
} as const;

/** The change marker, so colour is not carrying the meaning alone. */
const MARKERS = { added: "+", removed: "-", kept: " " } as const;

/** A line diff between two policy documents. */
export function PolicyDiff({ before, after }: Readonly<PolicyDiffProps>) {
  const lines = diffLines(before, after);
  const summary = diffSummary(lines);
  const abridged = withoutUnchangedRuns(lines);

  return (
    <div className="mere-stack">
      <p className="signet-muted">
        {countOf(summary.added, "line")} added,{" "}
        {countOf(summary.removed, "line")} removed, against the published
        version.
      </p>
      {/* A region that can be focused, so the diff can be scrolled from the
          keyboard as well as with a pointer. Lines are spans rather than divs,
          which a `pre` may not hold. */}
      <pre
        className="signet-code-block signet-diff"
        // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
        tabIndex={0}
        role="region"
        aria-label="Changes"
      >
        {abridged.map((entry, index) =>
          entry.change === "elided" ? (
            <span
              key={`elided-${String(index)}`}
              className="signet-diff-line signet-diff-elided"
            >
              … {countOf(entry.count, "unchanged line")}
            </span>
          ) : (
            <span
              key={`${String(entry.before ?? 0)}-${String(entry.after ?? 0)}-${String(index)}`}
              className={CHANGE_CLASSES[entry.change]}
            >
              <span aria-hidden="true">{MARKERS[entry.change]}</span>
              {entry.text}
            </span>
          ),
        )}
      </pre>
    </div>
  );
}
