/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * The form controls, asserted from server-rendered markup against Mere's field
 * contract: a label, an optional hint, one control and an optional error, in that
 * order, with the hint and error linked to the control.
 *
 * Author: John Grimes
 */

import { describe, expect, it } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";

import {
  CheckboxField,
  FormFooter,
  RadioField,
  SaveRow,
  SelectField,
  SubmitButton,
  TextAreaField,
  TextField,
} from "./fields.js";

/** Does nothing; the controls need a change handler to render as controlled. */
function ignore(): void {
  // Static markup never fires a change.
}

/** The value of `attribute` on the first element whose tag is `tag`. */
function attributeOf(markup: string, tag: string, attribute: string) {
  const element =
    new RegExp(String.raw`<${tag}\b[^>]*>`).exec(markup)?.[0] ?? "";
  return new RegExp(`${attribute}="([^"]*)"`).exec(element)?.[1];
}

describe("TextField", () => {
  const markup = renderToStaticMarkup(
    <TextField
      label="Client name"
      value="Cardiac"
      onChange={ignore}
      hint="Shown on the consent screen."
      error="Enter a name."
    />,
  );

  it("is a Mere field whose label names the input", () => {
    expect(markup).toStartWith('<div class="mere-field">');
    const id = attributeOf(markup, "input", "id");
    expect(id).toBeDefined();
    expect(markup).toContain(
      `<label class="mere-label" for="${id ?? ""}">Client name</label>`,
    );
  });

  it("orders the label, the hint, the control and the error", () => {
    const order = ["mere-label", "mere-hint", "mere-input", "mere-error"].map(
      (name) => markup.indexOf(name),
    );
    expect(order).toEqual([...order].toSorted((a, b) => a - b));
  });

  it("links the hint and the error to the input", () => {
    const describedBy = attributeOf(markup, "input", "aria-describedby") ?? "";
    const hintId = /<p class="mere-hint" id="([^"]+)"/.exec(markup)?.[1];
    const errorId = /<p class="mere-error" id="([^"]+)"/.exec(markup)?.[1];
    expect(hintId).toBeDefined();
    expect(describedBy.split(" ").toSorted()).toEqual(
      [hintId ?? "", errorId ?? ""].toSorted(),
    );
  });

  it("marks the input invalid while it carries an error", () => {
    expect(attributeOf(markup, "input", "aria-invalid")).toBe("true");
  });

  it("is neither invalid nor described when it has no error and no hint", () => {
    const plain = renderToStaticMarkup(
      <TextField label="Name" value="" onChange={ignore} />,
    );
    expect(plain).not.toContain("aria-invalid");
    expect(plain).not.toContain("aria-describedby");
    expect(plain).not.toContain("mere-error");
  });

  it("uses the Mere input class", () => {
    expect(attributeOf(markup, "input", "class")).toBe("mere-input");
  });
});

describe("TextAreaField", () => {
  it("uses the Mere textarea class", () => {
    const markup = renderToStaticMarkup(
      <TextAreaField label="Notes" value="" onChange={ignore} />,
    );
    expect(attributeOf(markup, "textarea", "class")).toBe("mere-textarea");
  });

  it("sets a monospace value in the code face", () => {
    // Only the face changes: the size stays the input size, so a phone does not
    // zoom the page when the field takes focus.
    const markup = renderToStaticMarkup(
      <TextAreaField label="URIs" value="" onChange={ignore} monospace />,
    );
    expect(attributeOf(markup, "textarea", "class")).toBe(
      "mere-textarea signet-mono",
    );
  });
});

describe("SelectField", () => {
  it("uses the Mere select class and keeps every option", () => {
    const markup = renderToStaticMarkup(
      <SelectField
        label="Kind"
        value="b"
        onChange={ignore}
        options={[
          { value: "a", label: "Apple" },
          { value: "b", label: "Banana" },
        ]}
      />,
    );
    expect(attributeOf(markup, "select", "class")).toBe("mere-select");
    expect(markup).toContain('<option value="a">Apple</option>');
    expect(markup).toContain('<option value="b" selected="">Banana</option>');
  });
});

describe("CheckboxField", () => {
  const markup = renderToStaticMarkup(
    <CheckboxField
      label="Confidential client"
      checked
      onChange={ignore}
      hint="Holds a secret."
    />,
  );

  it("wraps the box in a Mere check label so the text is the target", () => {
    expect(markup).toMatch(
      /<label class="mere-check"><input [^>]*class="mere-checkbox"[^>]*\/>Confidential client<\/label>/,
    );
  });

  it("links the hint to the box and keeps it out of the label", () => {
    const hintId = attributeOf(markup, "p", "id");
    expect(attributeOf(markup, "input", "aria-describedby")).toBe(hintId);
    expect(markup).toContain(
      `<p class="mere-hint signet-check-hint" id="${hintId ?? ""}">Holds a secret.</p>`,
    );
  });
});

describe("RadioField", () => {
  const markup = renderToStaticMarkup(
    <RadioField
      label="Client type"
      name="type"
      value=""
      onChange={ignore}
      required
      hint="Cannot be changed later."
      options={[
        {
          value: "public",
          label: "Public",
          description: "Runs in a browser.",
        },
        { value: "confidential", label: "Confidential" },
      ]}
    />,
  );

  it("is a fieldset named by its legend", () => {
    expect(markup).toStartWith('<fieldset class="mere-field"');
    expect(markup).toContain('<legend class="mere-label">Client type</legend>');
  });

  it("renders one required Mere radio per option, none chosen", () => {
    expect(markup.match(/class="mere-radio"/g)).toHaveLength(2);
    expect(markup.match(/required=""/g)).toHaveLength(2);
    expect(markup).not.toContain("checked");
  });

  it("describes an option beside its label, inside the tap target", () => {
    expect(markup).toContain(
      '<span class="mere-hint">Runs in a browser.</span>',
    );
  });

  it("links the hint to the group", () => {
    const hintId = attributeOf(markup, "p", "id");
    expect(attributeOf(markup, "fieldset", "aria-describedby")).toBe(hintId);
  });
});

describe("SubmitButton", () => {
  it("is the primary Mere button", () => {
    expect(renderToStaticMarkup(<SubmitButton>Save</SubmitButton>)).toBe(
      '<button type="submit" class="mere-btn mere-btn-primary">Save</button>',
    );
  });

  it("shows Mere's busy state and cannot be pressed twice while pending", () => {
    const markup = renderToStaticMarkup(
      <SubmitButton pending>Saving</SubmitButton>,
    );
    expect(markup).toContain('aria-busy="true"');
    expect(markup).toContain('disabled=""');
  });
});

describe("FormFooter", () => {
  it("offers the submit button first and Cancel as a secondary button", () => {
    const markup = renderToStaticMarkup(
      <FormFooter
        error={null}
        issues={{}}
        pending={false}
        submitLabel="Create client"
        onCancel={ignore}
      />,
    );
    expect(markup).toBe(
      '<div class="mere-row"><button type="submit" class="mere-btn mere-btn-primary">Create client</button><button type="button" class="mere-btn">Cancel</button></div>',
    );
  });

  it("reports a failure with no field issues as a danger alert", () => {
    const markup = renderToStaticMarkup(
      <FormFooter
        error={new Error("Network down")}
        issues={{}}
        pending={false}
        submitLabel="Create client"
      />,
    );
    expect(markup).toContain("mere-alert-danger");
  });

  it("leaves a failure with field issues to the fields", () => {
    const markup = renderToStaticMarkup(
      <FormFooter
        error={new Error("Invalid")}
        issues={{ name: "Enter a name." }}
        pending={false}
        submitLabel="Create client"
      />,
    );
    expect(markup).not.toContain("mere-alert");
  });
});

describe("SaveRow", () => {
  it("says why the button is disabled when nothing has changed", () => {
    const markup = renderToStaticMarkup(
      <SaveRow label="Save" hasChanges={false} pending={false} />,
    );
    expect(markup).toContain('disabled=""');
    expect(markup).toContain(
      '<span class="mere-hint">Nothing has changed.</span>',
    );
  });

  it("says nothing beside an enabled button", () => {
    const markup = renderToStaticMarkup(
      <SaveRow label="Save" hasChanges pending={false} />,
    );
    expect(markup).toBe(
      '<div class="mere-row"><button type="submit" class="mere-btn mere-btn-primary">Save</button></div>',
    );
  });
});
