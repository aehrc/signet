/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Reading a request body on the pages Signet serves to end users.
 *
 * The invitation page and the management page both validate a JSON body against a
 * contract and answer a bad one in the OAuth error shape those pages read, with the
 * first problem as the description. The admin API has its own reader, in
 * `../admin/requestBody.ts`, because its error shape is a different one.
 *
 * Author: John Grimes
 */

import type { SignetEnvironment } from "../context.js";
import type { Context } from "hono";
import type { ZodType } from "zod";

/**
 * Reads and validates a body, or answers 400 with the first problem.
 *
 * A body that is not JSON at all is validated as `null`, so it is refused by the
 * contract like any other body that does not hold.
 *
 * @param c - The request.
 * @param schema - The contract the body must satisfy.
 * @returns The parsed value, or the response to answer with instead.
 */
export async function readEndUserBody<T>(
  c: Context<SignetEnvironment>,
  schema: ZodType<T>,
): Promise<T | Response> {
  const { success, data, error } = schema.safeParse(
    await c.req.json().catch(() => null),
  );
  return success
    ? data
    : c.json(
        {
          error: "invalid_request",
          error_description: error.issues[0]?.message ?? "Invalid request",
        },
        400,
      );
}
