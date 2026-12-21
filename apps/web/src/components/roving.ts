/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Which item of a menu or a tab list a key moves focus to.
 *
 * Both follow the ARIA roving pattern Mere's component contracts describe: the
 * arrows on the list's own axis move one item and wrap, Home and End go to the
 * ends. Kept apart from the components so the decision is a plain function with
 * its own tests, and the components are left with the DOM work.
 *
 * Author: John Grimes
 */

/** The axis a list runs along: a menu is vertical, a tab list horizontal. */
export type Orientation = "vertical" | "horizontal";

/** The previous and next keys for each axis. */
const STEP_KEYS: Readonly<Record<Orientation, readonly [string, string]>> = {
  vertical: ["ArrowUp", "ArrowDown"],
  horizontal: ["ArrowLeft", "ArrowRight"],
};

/**
 * Works out where focus goes when a key is pressed inside a roving list.
 *
 * @param key - The `KeyboardEvent.key` that was pressed.
 * @param current - The index of the item that has focus.
 * @param count - How many items the list holds.
 * @param orientation - The axis the list runs along.
 * @returns The index to focus, or undefined when the key does not move focus and
 *   the caller should leave the event alone.
 * @example
 * ```ts
 * rovingIndex("ArrowDown", 2, 3, "vertical"); // 0, wrapping to the first item
 * rovingIndex("ArrowRight", 0, 2, "vertical"); // undefined
 * ```
 */
export function rovingIndex(
  key: string,
  current: number,
  count: number,
  orientation: Orientation,
): number | undefined {
  if (count === 0) {
    return undefined;
  }
  const [previous, next] = STEP_KEYS[orientation];
  switch (key) {
    case previous: {
      return (current - 1 + count) % count;
    }
    case next: {
      return (current + 1) % count;
    }
    case "Home": {
      return 0;
    }
    case "End": {
      return count - 1;
    }
    default: {
      return undefined;
    }
  }
}
