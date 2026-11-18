import type { useI18n } from "./i18n";

type T = ReturnType<typeof useI18n>["t"];
type Opts = { mrIid?: number | null; draft?: boolean; duplicate?: boolean; skipReason?: string | null };

// RF-GATE-01 skip reasons → short labels shown in place of a bare "No patch".
const SKIP_LABEL: Record<string, string> = {
  below_severity_threshold: "patchState.skipSeverity",
  low_confidence: "patchState.skipConfidence",
  excluded_path: "patchState.skipExcluded",
  excluded_rule: "patchState.skipExcluded",
  duplicate_location: "patchState.skipDuplicate",
};

/** One vocabulary and one colour per patch state, shared by every list and
 *  detail view. Colour carries the meaning; the label stays short. */
export function patchStateLabel(state: string, t: T, opts: Opts = {}): string {
  // RF-GATE-01 duplicates are stored as discarded markers, but nothing was
  // rejected: the fix lives on the original finding's patch.
  if (opts.duplicate) return t("patchState.duplicateLong");
  switch (state) {
    case "published":
      if (opts.draft) return t("patchState.publishedDraftLong");
      return opts.mrIid ? `PR #${opts.mrIid}` : t("patchState.publishedLong");
    case "merged":       return t("patchState.mergedLong");
    case "closed":       return t("patchState.closedLong");
    case "validated":    return t("patchState.readyLong");
    case "proposed":     return t("patchState.generatingLong");
    case "needs_review": return t("patchState.needsReviewLong");
    case "rejected":
    case "discarded":    return t("patchState.discardedLong");
    default:
      if (opts.skipReason && SKIP_LABEL[opts.skipReason]) return t(SKIP_LABEL[opts.skipReason]);
      return t("patchState.none");
  }
}

export function patchStateTag(state: string, opts: Opts = {}): string {
  if (opts.duplicate) return "tag t-no";
  switch (state) {
    case "published":    return opts.draft ? "tag t-warn" : "tag t-ac";
    case "merged":       return "tag t-merged";
    case "needs_review": return "tag t-warn";
    case "rejected":
    case "discarded":    return "tag t-bad";
    default:             return "tag t-no";
  }
}
