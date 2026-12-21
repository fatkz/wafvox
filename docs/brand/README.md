# Brand

The product name comes from the `PRODUCT_NAME` setting. In this repository the name is set to `wafvox`; if the setting is empty the interface shows "WAF Console". The wordmark is rendered everywhere as text from this setting, while the mark is a file independent of the name.

## Mark

A shield carries a W made of two letters V that join at a single apex in the middle. The light-coloured first V represents the incoming request, the mint-coloured second V the decision that was made; the shield says what the product is for. The mark is plain enough to stay legible at 16 pixels and has no gradient, lock or neon decoration. The owner chose it on 21 December 2026 in place of the earlier square mark.

| File | Usage |
|---|---|
| `web/public/brand/mark.svg` | Shield mark with its own graphite fill. Application icon, navigation bar, e-mail header |
| `web/public/brand/mark-mono.svg` | Single colour. Takes the colour of the surrounding text through `currentColor` |
| `web/app/icon.svg` | Browser tab icon |
| `docs/brand/lockup-dark.svg`, `docs/brand/lockup-light.svg` | Mark and wordmark side by side without a background, for document and repository headers; the dark file has light lettering for dark pages, the light file dark lettering for light pages |

## Colours

| Name | Dark theme | Light theme |
|---|---|---|
| Background | `#0B1015` | `#F7FAFA` |
| Surface | `#121A21` | `#FFFFFF` |
| Line | `#26343E` | `#DCE6E8` |
| Text | `#EAF2F5` | `#0B1015` |
| Accent | `#60E6BD` | `#0B7A5C` |

In the light theme accent text is written in `#0B7A5C`, because `#60E6BD` does not give enough contrast for text on a light background. The mint colour inside the mark is the same in both themes; its background is its own graphite shield.

## Rules

- Leave clear space around the mark of at least one quarter of the mark's width.
- The minimum size is 16 pixels. In a smaller area use only the single-colour version.
- Do not rotate, skew or shade the mark, and do not fill it with a gradient.
- An installation that changes the product name puts its own mark in place of `web/public/brand/mark.svg` and `web/app/icon.svg`.
