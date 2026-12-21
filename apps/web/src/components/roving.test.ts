/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Which item a key moves focus to, in a menu and in a tab list.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";

import { rovingIndex } from "./roving.js";

describe("rovingIndex in a vertical list (a menu)", () => {
  it("moves down one item", () => {
    expect(rovingIndex("ArrowDown", 0, 3, "vertical")).toBe(1);
  });

  it("wraps from the last item to the first", () => {
    expect(rovingIndex("ArrowDown", 2, 3, "vertical")).toBe(0);
  });

  it("moves up one item", () => {
    expect(rovingIndex("ArrowUp", 2, 3, "vertical")).toBe(1);
  });

  it("wraps from the first item to the last", () => {
    expect(rovingIndex("ArrowUp", 0, 3, "vertical")).toBe(2);
  });

  it("goes to the first item on Home and the last on End", () => {
    expect(rovingIndex("Home", 1, 3, "vertical")).toBe(0);
    expect(rovingIndex("End", 1, 3, "vertical")).toBe(2);
  });

  it("ignores the horizontal arrows", () => {
    // Left and Right mean nothing in a menu, so the caller must leave the
    // event alone rather than swallow it.
    expect(rovingIndex("ArrowLeft", 1, 3, "vertical")).toBeUndefined();
    expect(rovingIndex("ArrowRight", 1, 3, "vertical")).toBeUndefined();
  });
});

describe("rovingIndex in a horizontal list (tabs)", () => {
  it("moves right and wraps to the first tab", () => {
    expect(rovingIndex("ArrowRight", 0, 2, "horizontal")).toBe(1);
    expect(rovingIndex("ArrowRight", 1, 2, "horizontal")).toBe(0);
  });

  it("moves left and wraps to the last tab", () => {
    expect(rovingIndex("ArrowLeft", 1, 2, "horizontal")).toBe(0);
    expect(rovingIndex("ArrowLeft", 0, 2, "horizontal")).toBe(1);
  });

  it("ignores the vertical arrows", () => {
    expect(rovingIndex("ArrowDown", 0, 2, "horizontal")).toBeUndefined();
    expect(rovingIndex("ArrowUp", 0, 2, "horizontal")).toBeUndefined();
  });
});

describe("rovingIndex with nothing to move between", () => {
  it("returns nothing for an empty list", () => {
    expect(rovingIndex("ArrowDown", 0, 0, "vertical")).toBeUndefined();
    expect(rovingIndex("Home", 0, 0, "vertical")).toBeUndefined();
  });

  it("ignores keys that do not move focus", () => {
    expect(rovingIndex("Enter", 0, 3, "vertical")).toBeUndefined();
    expect(rovingIndex("a", 0, 3, "horizontal")).toBeUndefined();
  });
});
