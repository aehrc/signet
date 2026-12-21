/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./app.js";

// Mere's tokens, then its components, then Signet's own rules. The first two are
// copied unchanged from the design system; see `../design-system/`.
import "../design-system/tokens.css";
import "../design-system/components.css";
import "./styles.css";

const container = document.querySelector("#root");
if (!container) {
  throw new Error("Root container #root is missing from the document");
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
