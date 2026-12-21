/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The choice list, asserted from its server-rendered markup.
 *
 * This list is how a person picks a persona to continue as, or the record an
 * authorization is about, so its entries are the controls a phone user taps to
 * get through the flow. Each is a full-width button sized from Mere's control
 * token, which is 44px with touch; static markup can hold the structure, and
 * `e2e/tests/responsive.spec.ts` measures what the browser makes of it.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { ChoiceList } from "./choiceList.js";

/** Two choices, one of which carries a long identifier as its detail. */
const CHOICES = [
  { value: "persona-1", label: "Pat Patient", detail: "Patient/pat-9" },
  {
    value: "persona-2",
    label: "persona-target",
    detail: "1786875371183-463673-a-very-long-unbroken-identifier",
  },
  { value: "patient-3", label: "pat-3" },
] as const;

describe("ChoiceList", () => {
  const markup = renderToStaticMarkup(
    <ChoiceList choices={CHOICES} disabled={false} onChoose={() => undefined}>
      <p>Or continue as</p>
    </ChoiceList>,
  );

  it("offers each choice as a full-width button in a list", () => {
    // A list item per choice, each holding one button, so a screen reader
    // announces how many there are to choose between.
    expect(markup).toContain('<ul class="signet-list">');
    expect(
      markup.match(
        /<li><button type="button" class="signet-pressable signet-choice"/g,
      ),
    ).toHaveLength(CHOICES.length);
  });

  it("shows the detail beside the label as text that may wrap", () => {
    // A reference is an identifier, not code, so it takes the body face.
    expect(markup).toContain(
      '<span class="signet-choice-detail">Patient/pat-9</span>',
    );
    // A choice with no detail has nothing beside its label.
    expect(markup).toContain(">pat-3</button>");
  });

  it("puts what explains the list before it", () => {
    expect(markup.indexOf("Or continue as")).toBeLessThan(
      markup.indexOf("signet-list"),
    );
  });

  it("disables every choice while one is being acted on", () => {
    const pending = renderToStaticMarkup(
      <ChoiceList choices={CHOICES} disabled onChoose={() => undefined} />,
    );
    expect(pending.match(/<button [^>]*disabled=""/g)).toHaveLength(
      CHOICES.length,
    );
  });

  it("renders nothing when there is nothing to choose between", () => {
    expect(
      renderToStaticMarkup(
        <ChoiceList choices={[]} disabled={false} onChoose={() => undefined} />,
      ),
    ).toBe("");
  });
});
