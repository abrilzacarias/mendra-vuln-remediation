import { useState } from "react";
import { ApiError } from "../api/client";
import { findingsApi, patchesApi } from "../api/endpoints";
import { useI18n } from "../i18n";
import { useRepos } from "../repos/RepoContext";
import { useConfirm, type ConfirmOptions } from "./ConfirmDialog";

/**
 * Human-triggered actions on a patch's MR. The backend calls GitLab with the
 * reviewer's own token, so GitLab's permissions and approval rules apply and
 * its audit log names the reviewer.
 */

type Props = { patchId: string; mrIid: number; onDone: () => void };

function apiDetail(e: unknown): unknown {
  return e instanceof ApiError ? (e.body as { detail?: unknown } | undefined)?.detail : undefined;
}

/** True when the user's GitLab access on the selected repo clears REVIEW_LEVEL.
 *  Gates the write controls below; the backend enforces the same threshold, so
 *  this is UX only — see docs/access-control.md. */
export function useCanReview(): boolean {
  return useRepos().capabilities?.can_review ?? false;
}

/** Shown in place of a write control when the user cannot review: visible but
 *  disabled, with a tooltip saying why, so the read-only view stays legible. */
export function DisabledAction({ label, className = "btn pri w" }: { label: string; className?: string }) {
  const { t } = useI18n();
  return (
    <button type="button" className={className} disabled title={t("findingDetail.noReviewAccess")}>
      {label}
    </button>
  );
}

function ErrorLine({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <div className="mu" role="alert" style={{ fontSize: 12, color: "var(--error-text)" }}>
      {error}
    </div>
  );
}

function ActionButton({
  label, busyLabel, confirm: confirmOpts, failText, run, onDone, className = "btn pri w",
}: {
  label: string;
  busyLabel: string;
  confirm: ConfirmOptions;
  failText: string;
  run: () => Promise<unknown>;
  onDone: () => void;
  className?: string;
}) {
  const [confirm, dialog] = useConfirm();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onClick() {
    if (!(await confirm(confirmOpts)).ok) return;
    setBusy(true);
    setError(null);
    try {
      await run();
      onDone();
    } catch (e) {
      const detail = apiDetail(e);
      setError(typeof detail === "string" ? detail : failText);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button type="button" className={className} disabled={busy} onClick={onClick}>
        {busy ? busyLabel : label}
      </button>
      <ErrorLine error={error} />
      {dialog}
    </>
  );
}

export function MergeButton({ patchId, mrIid, onDone }: Props) {
  const { t } = useI18n();
  const canReview = useCanReview();
  const [confirm, dialog] = useConfirm();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function merge(removeDraft: boolean) {
    setBusy(true);
    setError(null);
    try {
      await patchesApi.merge(patchId, removeDraft);
      onDone();
    } catch (e) {
      const detail = apiDetail(e);
      // The MR was put back in Draft outside this page (or the mirror is stale).
      if (!removeDraft && typeof detail === "object" && detail !== null && (detail as { code?: string }).code === "draft") {
        setBusy(false);
        const again = await confirm({
          title: t("findingDetail.mergeDraftTitle", { iid: mrIid }),
          body: t("findingDetail.mergeDraftConfirm", { iid: mrIid }),
          confirmLabel: t("findingDetail.mergePr", { iid: mrIid }),
        });
        if (again.ok) await merge(true);
        return;
      }
      setError(typeof detail === "string" ? detail : t("findingDetail.mergeFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function onClick() {
    const answer = await confirm({
      title: t("findingDetail.mergePr", { iid: mrIid }),
      body: t("findingDetail.mergeConfirm", { iid: mrIid }),
      confirmLabel: t("findingDetail.mergeConfirmButton"),
    });
    if (answer.ok) await merge(false);
  }

  if (!canReview) return <DisabledAction label={t("findingDetail.mergePr", { iid: mrIid })} />;

  return (
    <>
      <button type="button" className="btn pri w" disabled={busy} onClick={onClick}>
        {busy ? t("findingDetail.mergeInFlight") : t("findingDetail.mergePr", { iid: mrIid })}
      </button>
      <ErrorLine error={error} />
      {dialog}
    </>
  );
}

export function ReadyButton({ patchId, mrIid, onDone }: Props) {
  const { t } = useI18n();
  if (!useCanReview()) return <DisabledAction label={t("findingDetail.markReady")} />;
  return (
    <ActionButton
      label={t("findingDetail.markReady")}
      busyLabel={t("findingDetail.markReadyInFlight")}
      confirm={{
        title: t("findingDetail.markReadyTitle", { iid: mrIid }),
        body: t("findingDetail.markReadyConfirm", { iid: mrIid }),
        confirmLabel: t("findingDetail.markReady"),
      }}
      failText={t("findingDetail.markReadyFailed")}
      run={() => patchesApi.ready(patchId)}
      onDone={onDone}
    />
  );
}

/** Turns an open MR down without merging (published → closed). The in-app
 *  equivalent of GitLab's Close, so a Draft nobody wants can be discarded here. */
export function CloseButton({ patchId, mrIid, onDone }: Props) {
  const { t } = useI18n();
  if (!useCanReview()) return <DisabledAction label={t("findingDetail.closeMr")} className="btn sm gh" />;
  return (
    <ActionButton
      label={t("findingDetail.closeMr")}
      busyLabel={t("findingDetail.closeMrInFlight")}
      confirm={{
        title: t("findingDetail.closeMrTitle", { iid: mrIid }),
        body: t("findingDetail.closeMrConfirm", { iid: mrIid }),
        confirmLabel: t("findingDetail.closeMr"),
        tone: "danger",
      }}
      failText={t("findingDetail.closeMrFailed")}
      run={() => patchesApi.close(patchId)}
      onDone={onDone}
      className="btn sm gh"
    />
  );
}

/** Reopens an MR that was closed (closed → published), the inverse of Close.
 *  GitLab restores it as it was, so a Draft returns as a Draft. */
export function ReopenButton({ patchId, mrIid, onDone }: Props) {
  const { t } = useI18n();
  if (!useCanReview()) return <DisabledAction label={t("findingDetail.reopenMr")} className="btn sm gh" />;
  return (
    <ActionButton
      label={t("findingDetail.reopenMr")}
      busyLabel={t("findingDetail.reopenMrInFlight")}
      confirm={{
        title: t("findingDetail.reopenMrTitle", { iid: mrIid }),
        body: t("findingDetail.reopenMrConfirm", { iid: mrIid }),
        confirmLabel: t("findingDetail.reopenMr"),
      }}
      failText={t("findingDetail.reopenMrFailed")}
      run={() => patchesApi.reopen(patchId)}
      onDone={onDone}
      className="btn sm gh"
    />
  );
}

export function OverrideButton({ patchId, reason, onDone }: { patchId: string; reason: string | null; onDone: () => void }) {
  const { t } = useI18n();
  if (!useCanReview()) return <DisabledAction label={t("findingDetail.overrideOpen")} />;
  return (
    <ActionButton
      label={t("findingDetail.overrideOpen")}
      busyLabel={t("findingDetail.overrideInFlight")}
      confirm={{
        title: t("findingDetail.overrideOpen"),
        body: t("findingDetail.overrideConfirm", { reason: reason || t("findingDetail.overrideNoReason") }),
        confirmLabel: t("findingDetail.overrideOpen"),
      }}
      failText={t("findingDetail.overrideFailed")}
      run={() => patchesApi.publish(patchId)}
      onDone={onDone}
    />
  );
}

/** Finding-level verdict, not a patch action: it also mutes the same code in
 *  later scans (RF-GATE-01), so it asks for a reason to leave an audit trail. */
export function FalsePositiveButton({ findingId, marked, onDone }: { findingId: string; marked: boolean; onDone: () => void }) {
  const { t } = useI18n();
  const canReview = useCanReview();
  const [confirm, dialog] = useConfirm();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onClick() {
    const answer = await confirm(marked
      ? {
          title: t("findingDetail.unmarkFalsePositive"),
          body: t("findingDetail.unmarkFalsePositiveConfirm"),
          confirmLabel: t("findingDetail.unmarkFalsePositive"),
        }
      : {
          title: t("findingDetail.markFalsePositive"),
          body: t("findingDetail.falsePositiveConfirm"),
          confirmLabel: t("findingDetail.markFalsePositive"),
          input: { label: t("findingDetail.falsePositiveReason"), placeholder: t("findingDetail.falsePositivePlaceholder") },
        });
    if (!answer.ok) return;
    setBusy(true);
    setError(null);
    try {
      await (marked
        ? findingsApi.unmarkFalsePositive(findingId)
        : findingsApi.markFalsePositive(findingId, answer.value || undefined));
      onDone();
    } catch (e) {
      const detail = apiDetail(e);
      setError(typeof detail === "string" ? detail : t("findingDetail.falsePositiveFailed"));
    } finally {
      setBusy(false);
    }
  }

  if (!canReview) {
    return (
      <DisabledAction
        label={marked ? t("findingDetail.unmarkFalsePositive") : t("findingDetail.markFalsePositive")}
        className={marked ? "btn pri w" : "btn sm gh"}
      />
    );
  }

  return (
    <>
      <button type="button" className={marked ? "btn pri w" : "btn sm gh"} disabled={busy} onClick={onClick}>
        {marked ? t("findingDetail.unmarkFalsePositive") : t("findingDetail.markFalsePositive")}
      </button>
      <ErrorLine error={error} />
      {dialog}
    </>
  );
}
