/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

// Fails when the web app's own CSS holds a literal colour or size.
//
// Mere, the design system the web app is built on, defines every colour, size and
// space as a token, in light and dark and in its two densities. A literal in
// project CSS is a value that does not follow the theme or the pointer, and the
// check that catches it is the one Mere's own guide gives, run over every
// stylesheet under `apps/web/src` - Mere's copies in `apps/web/design-system` are
// not the project's and are left alone.
//
// The one allowed literal is the `48rem` breakpoint in a media query, where custom
// properties cannot be used. Comments are removed first, so prose about a size is
// not mistaken for one.
//
// Usage: node scripts/checkTokens.mjs [directory]

import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

/** Colours as hex or as functions, and sizes in px, rem or em. */
const LITERAL =
  /#[0-9a-fA-F]{3,8}\b|\b(rgb|hsl|oklch|oklab)a?\(|\b[0-9.]+(px|rem|em)\b/g;

/** The breakpoint Mere uses, which a media query has to spell out. */
const BREAKPOINT = /@media\s*\(max-width:\s*48rem\)/;

const root = process.argv[2] ?? "apps/web/src";

const stylesheets = readdirSync(root, { recursive: true })
  .map(String)
  .filter((file) => file.endsWith(".css"))
  .map((file) => path.join(root, file));

const findings = [];
for (const file of stylesheets) {
  // Blank out comments but keep their newlines, so line numbers still hold.
  const source = readFileSync(file, "utf8").replaceAll(
    /\/\*[\s\S]*?\*\//g,
    (comment) => comment.replaceAll(/[^\n]/g, " "),
  );
  for (const [index, line] of source.split("\n").entries()) {
    if (BREAKPOINT.test(line)) {
      continue;
    }
    for (const match of line.matchAll(LITERAL)) {
      findings.push(`${file}:${String(index + 1)}: ${match[0]}`);
    }
  }
}

if (findings.length > 0) {
  console.error(
    `Literal colours or sizes in project CSS; use a Mere token instead:\n${findings.join("\n")}`,
  );
  process.exit(1);
}
console.log(
  `No literal colours or sizes in ${String(stylesheets.length)} stylesheets.`,
);
