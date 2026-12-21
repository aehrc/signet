/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The rule card's controls, asserted from server-rendered markup.
 *
 * The move and delete controls are icon-only, so what these tests pin is that each
 * still names its action for assistive technology and shows that name as a tooltip
 * for a sighted reader, and that the expansion state is exposed rather than only
 * drawn.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { RuleCard } from "./ruleCard.js";

import type { AnyRule } from "./rules.js";
import type { EndpointKind, PolicyDocument } from "@signet/core";

const rule: AnyRule = { id: "grant-abc123", match: "patient/*.r", allow: true };

const document: PolicyDocument = {
  version: 1,
  scopeGrants: [rule],
  claimRules: [],
  contextRules: [],
  defaults: { accessTokenTtl: 300, refreshTokenTtl: 3600 },
};

/** Renders the card at the given position with the given state and kind. */
function render(
  expanded: boolean,
  disabled = false,
  kind: EndpointKind = "smart",
  position = 1,
): string {
  return renderToStaticMarkup(
    <RuleCard
      list="scopeGrants"
      kind={kind}
      document={document}
      rule={rule}
      position={position}
      total={2}
      summary="Allow patient reads"
      enabled
      disabled={disabled}
      expanded={expanded}
      onToggle={() => undefined}
      onChange={() => undefined}
    >
      <p>fields</p>
    </RuleCard>,
  );
}

/**
 * The control with the given name, its icon and its tooltip, as markup.
 *
 * There is no DOM in this suite, so the icon button is matched whole: the anchor
 * that positions the tooltip, the button named by its label, and the tooltip
 * beside it.
 */
function iconButton(markup: string, name: string): RegExpMatchArray | null {
  return new RegExp(
    `<div class="mere-anchor"><button ([^>]*aria-label="${name}"[^>]*)>(<svg[^>]*>.*?</svg>)</button><span class="mere-tooltip" aria-hidden="true">${name}</span></div>`,
    "u",
  ).exec(markup);
}

describe("RuleCard", () => {
  it("tells an OAuth endpoint's operator that the description reaches end users", () => {
    expect(render(true, false, "oauth")).toContain(
      "Shown to end users on the consent screen",
    );
    expect(render(true, false, "smart")).not.toContain(
      "Shown to end users on the consent screen",
    );
  });

  it("draws each move and delete control as a named icon button with a tooltip", () => {
    const markup = render(false);
    for (const [name, icon] of [
      ["Move earlier", "lucide-arrow-up"],
      ["Move later", "lucide-arrow-down"],
      ["Delete rule", "lucide-trash-2"],
    ] as const) {
      const match = iconButton(markup, name);
      expect(match).not.toBeNull();
      // The icon is the button's only content and is decoration: the label is
      // the name, and the tooltip repeats it outside the button.
      const svg = match?.[2] ?? "";
      expect(svg).toContain(icon);
      expect(svg).toContain('aria-hidden="true"');
    }
    expect(markup).not.toMatch(/>Delete</u);
  });

  it("keeps the move pair together in one row of controls", () => {
    expect(render(false)).toMatch(
      /<div class="mere-row"><div class="mere-anchor"><button [^>]*aria-label="Move earlier"[^>]*>.*?<\/div><div class="mere-anchor"><button [^>]*aria-label="Move later"/u,
    );
  });

  it("disables a move that would leave the list", () => {
    const first = render(false, false, "smart", 1);
    expect(iconButton(first, "Move earlier")?.[1]).toContain("disabled");
    expect(iconButton(first, "Move later")?.[1]).not.toContain("disabled");
    const last = render(false, false, "smart", 2);
    expect(iconButton(last, "Move earlier")?.[1]).not.toContain("disabled");
    expect(iconButton(last, "Move later")?.[1]).toContain("disabled");
  });

  it("exposes the expansion state and points the chevron to match", () => {
    const collapsed = render(false);
    expect(collapsed).toMatch(
      /<button [^>]*aria-expanded="false"[^>]*>.*lucide-chevron-down/u,
    );
    expect(collapsed).not.toContain("<p>fields</p>");

    const expanded = render(true);
    expect(expanded).toMatch(
      /<button [^>]*aria-expanded="true"[^>]*>.*lucide-chevron-up/u,
    );
    expect(expanded).toContain("<p>fields</p>");
  });

  it("shows no edit controls when editing is disabled", () => {
    const markup = render(false, true);
    expect(markup).not.toContain('aria-label="Delete rule"');
    expect(markup).not.toContain('aria-label="Move earlier"');
    expect(markup).not.toContain('aria-label="Move later"');
  });
});
