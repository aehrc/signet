/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The operator's message on the sign-in page, asserted from its server-rendered markup.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import { LoginMessage } from "./loginMessage.js";

describe("LoginMessage", () => {
  it("renders nothing when the endpoint has no message", () => {
    expect(renderToStaticMarkup(<LoginMessage message={null} />)).toBe("");
  });

  it("links an email address in the message to mailto", () => {
    const markup = renderToStaticMarkup(
      <LoginMessage message="Contact us at pathling@csiro.au if you want an account." />,
    );

    expect(markup).toContain(
      '<a href="mailto:pathling@csiro.au">pathling@csiro.au</a>',
    );
    expect(markup).toContain("Contact us at ");
    expect(markup).toContain(" if you want an account.");
  });

  it("escapes markup in the message rather than rendering it", () => {
    // The message is shown to every end user of the endpoint, so HTML in it must
    // arrive as text.
    const markup = renderToStaticMarkup(
      <LoginMessage message={'<img src=x onerror="alert(1)">'} />,
    );

    expect(markup).not.toContain("<img");
    expect(markup).toContain("&lt;img");
  });

  it("lets a long address wrap rather than widen the panel", () => {
    // A form URL or a long email address is one word with nothing to break at,
    // so on a phone the whole sign-in page would scroll sideways unless it may
    // break anywhere. `signet-message` sets `overflow-wrap: anywhere`.
    const markup = renderToStaticMarkup(
      <LoginMessage message={`https://example.org/${"x".repeat(120)}`} />,
    );

    expect(markup).toContain('<p class="signet-message">');
  });

  it("keeps the operator's line breaks", () => {
    // `signet-message` also sets `white-space: pre-line`, so the newline in the
    // text node is shown as a break.
    const markup = renderToStaticMarkup(
      <LoginMessage message={"Line one.\nLine two."} />,
    );

    expect(markup).toContain('<p class="signet-message">Line one.\nLine two.');
  });

  it("is an information alert announced politely", () => {
    const markup = renderToStaticMarkup(<LoginMessage message="Hello." />);

    expect(markup).toMatch(
      /^<div class="mere-alert mere-alert-info" role="status">/,
    );
  });
});
