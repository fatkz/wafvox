import type { TestModel } from "../api/sitetest.ts";
import { formatFixed, translate, translateDynamic } from "../i18n/index.ts";
import type { Lang } from "../prefs.ts";

export function modelText(model: TestModel | null | undefined, lang: Lang): string {
  if (!model) {
    return "—";
  }
  if (model.state !== "scored") {
    return translateDynamic(lang, "testModel", model.state, "testModel.other");
  }
  const score = formatFixed(lang, model.score, 2);
  if (model.blocked) {
    return translate(lang, "test.model.blocked", { score });
  }
  return model.would_block ? translate(lang, "test.model.flagged", { score }) : score;
}
