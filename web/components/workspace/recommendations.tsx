"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, Drawer, EmptyState, Pagination, StateBadge } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  Dialog,
  ErrorNotice,
  Fact,
  Facts,
  LinkButton,
  Notice,
  SelectField,
  TextAreaField,
  TextLink,
} from "@/components/ui";
import { ResourceView, useCursor, useResource, useUrlFilters } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { AiProposal, AiRecommendation, PolicyDraft, PolicyParam } from "@/lib/api/types";
import type { FilterSchema } from "@/lib/filters";
import { can } from "@/lib/permissions";

const STATES = ["open", "dismissed", "approved"] as const;
const VERDICTS = ["useful", "not_useful"] as const;
type Verdict = (typeof VERDICTS)[number];

const RECOMMENDATION_FILTERS = {
  state: { kind: "enum", values: STATES },
  after: { kind: "text", pattern: /^[A-Za-z0-9._:~-]+$/, max: 120 },
  rec: { kind: "text", pattern: /^[A-Za-z0-9._:~-]+$/, max: 120 },
} as const satisfies FilterSchema;

const STATE_TONES: Record<string, DecisionState> = {
  open: "review",
  approved: "allow",
  dismissed: "neutral",
};
const NOTE_MAX = 250;
const PAGE = 25;

function currentMaximum(draft: PolicyDraft, change: AiProposal): number | undefined {
  const route = (draft.routes ?? []).find((item) => item.id === change.route_id);
  const lists: Record<string, PolicyParam[] | null | undefined> = {
    query: route?.query,
    path: route?.path_params,
    header: route?.headers,
    body: route?.body?.fields,
  };
  return (lists[change.location] ?? []).find((param) => param.name === change.field)?.max_length;
}

function Difference(props: { change: AiProposal }) {
  const { t } = useApp();
  const { change } = props;
  const draft = useResource(`draft:${change.site_id}`, (signal) => api.policy.draft(change.site_id, signal));
  return (
    <ResourceView state={draft} rows={1}>
      {(data) => {
        const before = currentMaximum(data, change);
        return (
          <div className="flex flex-col gap-2" data-testid="rec-difference">
            <p className="font-mono text-xs text-muted">{`${change.route_id} · ${change.location}.${change.field}`}</p>
            <dl className="overflow-hidden rounded-md border border-line font-mono text-xs">
              <div className="flex flex-wrap gap-x-3 bg-bad-bg px-3 py-1.5 text-bad-fg">
                <dt className="font-sans font-semibold">{t("recs.diffBefore")}</dt>
                <dd data-testid="rec-before">{`max_length: ${before ?? t("recs.diffUnknown")}`}</dd>
              </div>
              <div className="flex flex-wrap gap-x-3 bg-ok-bg px-3 py-1.5 text-ok-fg">
                <dt className="font-sans font-semibold">{t("recs.diffAfter")}</dt>
                <dd data-testid="rec-after">{`max_length: ${change.max_length}`}</dd>
              </div>
            </dl>
            {change.observed_reason ? (
              <p className="text-xs text-muted">
                {t("recs.observedReason")}: <code>{change.observed_reason}</code>
              </p>
            ) : null}
          </div>
        );
      }}
    </ResourceView>
  );
}

function Detail(props: { item: AiRecommendation; onChanged: () => void }) {
  const { t, time, label } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const { item } = props;
  const [verdict, setVerdict] = useState<Verdict>("useful");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [confirming, setConfirming] = useState<"approve" | "dismiss" | null>(null);
  const [decisionNote, setDecisionNote] = useState("");
  const evaluation = item.evaluation;
  const change = item.proposed_change.available ? item.proposed_change.change : null;
  const open = item.state === "open";

  async function run(name: string, action: () => Promise<unknown>, message: string) {
    setBusy(name);
    setError(undefined);
    try {
      await action();
      setConfirming(null);
      toast("ok", message);
      props.onChanged();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  function sendFeedback(event: FormEvent) {
    event.preventDefault();
    void run("feedback", () => api.ai.feedback(item.id, verdict, note.trim()), t("recs.feedbackSaved"));
  }

  return (
    <>
      <div className="flex flex-wrap gap-2">
        <StateBadge state={STATE_TONES[item.state] ?? "neutral"} testId="rec-state">
          {label("recState", item.state)}
        </StateBadge>
        <StateBadge state="info">{label("recKind", item.kind)}</StateBadge>
      </div>
      <Notice tone="warn" title={t("recs.scoreTitle")} testId="rec-score-note">
        {item.score_note ? (
          <p>
            {t("recs.serviceNote")}: {item.score_note}
          </p>
        ) : (
          <p>{t("recs.scoreLead")}</p>
        )}
      </Notice>
      <ErrorNotice error={error} testId="rec-error" />
      <Facts>
        <Fact label={t("events.route")}>
          <code className="text-xs break-all">{`${item.method} ${item.route}`}</code>
        </Fact>
        <Fact label={t("events.field")}>
          <code className="text-xs">{`${item.location}.${item.field}`}</code>
        </Fact>
        <Fact label={t("ai.model")} testId="rec-model">
          <code className="text-xs break-all">{`${item.model.name} ${item.model.version}`}</code>
        </Fact>
        <Fact label={t("connector.provider")}>{label("aiProvider", item.model.provider)}</Fact>
        <Fact label={t("restriction.created")}>{time(item.created_at)}</Fact>
      </Facts>
      <h3 className="text-sm font-semibold text-fg">{t("recs.evaluation")}</h3>
      {evaluation.question ? <p className="text-sm text-muted">{evaluation.question}</p> : null}
      <Facts>
        <Fact label={t("recs.reviews")} testId="rec-reviews">
          {t("recs.reviewsValue", { agreeing: evaluation.agreeing, reviews: evaluation.reviews })}
        </Fact>
        <Fact label={t("recs.share")}>{`${evaluation.share_percent} %`}</Fact>
        <Fact label={t("recs.meanScore")}>{evaluation.mean_score.toFixed(2)}</Fact>
        <Fact label={t("recs.scoreRange")}>
          {`${evaluation.min_score.toFixed(2)} – ${evaluation.max_score.toFixed(2)}`}
        </Fact>
        <Fact label={t("recs.thresholds")}>
          {t("recs.thresholdsValue", {
            reviews: evaluation.min_reviews,
            share: evaluation.min_share_percent,
            bound: evaluation.score_bound.toFixed(2),
          })}
        </Fact>
        <Fact label={t("recs.window")}>
          {`${time(evaluation.window_start)} – ${time(evaluation.window_end)}`}
        </Fact>
      </Facts>
      <h3 className="text-sm font-semibold text-fg">{t("recs.examples")}</h3>
      {(item.examples ?? []).length === 0 ? (
        <p className="text-sm text-muted">{t("recs.examplesNone")}</p>
      ) : (
        <ul className="flex flex-col gap-2" data-testid="rec-examples">
          {(item.examples ?? []).map((example) => (
            <li key={example.sample_id} className="rounded-md border border-line bg-raised px-3 py-2">
              <code className="block text-xs break-all text-fg">{example.excerpt}</code>
              <p className="tabular mt-1 text-xs text-muted">
                {t("recs.exampleMeta", { score: example.score.toFixed(2) })}
                {example.truncated ? ` · ${t("recs.truncated")}` : ""}
              </p>
            </li>
          ))}
        </ul>
      )}
      <p className="text-xs text-muted">{t("recs.examplesMasked")}</p>
      <h3 className="text-sm font-semibold text-fg">{t("recs.proposal")}</h3>
      {change ? (
        <Difference change={change} />
      ) : (
        <Notice tone="info" title={t("recs.noProposal")} testId="rec-no-proposal">
          {item.proposed_change.reason}
        </Notice>
      )}
      <Notice tone="info" title={t("recs.draftOnlyTitle")} testId="rec-draft-only">
        {t("recs.draftOnlyLead")}
      </Notice>
      {item.state === "approved" ? (
        <LinkButton href="/app/endpoints?view=versions" variant="primary" testId="rec-open-versions">
          {t("recs.openVersions")}
        </LinkButton>
      ) : null}
      {item.decided_at ? (
        <p className="text-xs text-muted" data-testid="rec-decision">
          {t("recs.decided", { by: item.decided_by ?? t("common.none"), at: time(item.decided_at) })}
          {item.decision_note ? ` · ${item.decision_note}` : ""}
        </p>
      ) : null}
      {open ? (
        <div className="flex flex-wrap gap-2">
          {change && can(org, "policy.write") ? (
            <Button variant="primary" onClick={() => setConfirming("approve")} data-testid="rec-approve">
              {t("recs.approve")}
            </Button>
          ) : null}
          {can(org, "org.update") ? (
            <Button onClick={() => setConfirming("dismiss")} data-testid="rec-dismiss">
              {t("recs.dismiss")}
            </Button>
          ) : null}
        </div>
      ) : null}
      <form
        onSubmit={sendFeedback}
        noValidate
        className="flex flex-col gap-3 rounded-lg border border-line p-3"
        data-testid="rec-feedback-form"
      >
        <h3 className="text-sm font-semibold text-fg">{t("recs.feedback")}</h3>
        {item.feedback ? (
          <p className="text-xs text-muted" data-testid="rec-feedback-current">
            {t("recs.feedbackCurrent", {
              verdict: label("recVerdict", item.feedback.verdict),
              by: item.feedback.by,
              at: time(item.feedback.at),
            })}
          </p>
        ) : null}
        <fieldset className="flex flex-wrap gap-x-5 gap-y-1">
          <legend className="mb-1 text-sm font-medium text-fg">{t("recs.verdict")}</legend>
          {VERDICTS.map((value) => (
            <label key={value} className="flex min-h-9 items-center gap-2 text-sm text-fg">
              <input
                type="radio"
                name="verdict"
                checked={verdict === value}
                onChange={() => setVerdict(value)}
                className="size-4 accent-accent"
                data-testid={`rec-verdict-${value}`}
              />
              {label("recVerdict", value)}
            </label>
          ))}
        </fieldset>
        <TextAreaField
          label={t("recs.note")}
          optional
          value={note}
          maxLength={NOTE_MAX}
          onChange={(event) => setNote(event.target.value)}
          testId="rec-feedback-note"
        />
        <div>
          <Button type="submit" busy={busy === "feedback"} data-testid="rec-feedback-submit">
            {t("recs.feedbackSubmit")}
          </Button>
        </div>
      </form>
      <Dialog
        open={confirming !== null}
        title={confirming === "approve" ? t("recs.approveTitle") : t("recs.dismissTitle")}
        onClose={() => setConfirming(null)}
        testId="rec-confirm-dialog"
      >
        {confirming === "approve" ? (
          <>
            <p className="text-sm text-muted">{t("recs.approveLead")}</p>
            <ErrorNotice error={error} testId="rec-confirm-error" />
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setConfirming(null)}>{t("common.cancel")}</Button>
              <Button
                variant="primary"
                busy={busy === "approve"}
                onClick={() => void run("approve", () => api.ai.approve(item.id), t("recs.approved"))}
                data-testid="rec-approve-confirm"
              >
                {t("recs.approveConfirm")}
              </Button>
            </div>
          </>
        ) : null}
        {confirming === "dismiss" ? (
          <>
            <p className="text-sm text-muted">{t("recs.dismissLead")}</p>
            <ErrorNotice error={error} testId="rec-confirm-error" />
            <TextAreaField
              label={t("recs.note")}
              optional
              value={decisionNote}
              maxLength={NOTE_MAX}
              onChange={(event) => setDecisionNote(event.target.value)}
              testId="rec-dismiss-note"
            />
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setConfirming(null)}>{t("common.cancel")}</Button>
              <Button
                variant="danger"
                busy={busy === "dismiss"}
                onClick={() =>
                  void run("dismiss", () => api.ai.dismiss(item.id, decisionNote.trim()), t("recs.dismissed"))
                }
                data-testid="rec-dismiss-confirm"
              >
                {t("recs.dismiss")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
    </>
  );
}

export function Recommendations() {
  const { t, time, label } = useApp();
  const { org } = useSession();
  const orgId = org?.organization_id ?? null;
  const [filters, setFilters] = useUrlFilters(RECOMMENDATION_FILTERS);
  const cursor = useCursor(filters.after, (after) => setFilters({ after, rec: "" }));
  const state = useResource(
    orgId === null ? null : `recommendations:${orgId}:${filters.state}:${filters.after}`,
    (signal) => api.ai.recommendations({ state: filters.state, after: filters.after, limit: PAGE }, signal),
  );
  const items = state.data?.items ?? [];
  const selected = items.find((item) => item.id === filters.rec) ?? null;
  const columns: Column<AiRecommendation>[] = [
    {
      id: "kind",
      header: t("recs.kind"),
      cell: (row) => (
        <button
          type="button"
          onClick={() => setFilters({ rec: row.id })}
          className="min-h-6 text-left font-medium text-link underline underline-offset-2"
          data-testid="rec-open"
        >
          {label("recKind", row.kind)}
        </button>
      ),
    },
    { id: "route", header: t("events.route"), mono: true, cell: (row) => `${row.method} ${row.route}` },
    { id: "field", header: t("events.field"), mono: true, cell: (row) => `${row.location}.${row.field}` },
    { id: "model", header: t("ai.model"), mono: true, cell: (row) => row.model.name },
    {
      id: "share",
      header: t("recs.share"),
      align: "end",
      cell: (row) => `${row.evaluation.share_percent} %`,
    },
    {
      id: "state",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge state={STATE_TONES[row.state] ?? "neutral"} testId="rec-row-state">
          {label("recState", row.state)}
        </StateBadge>
      ),
    },
    {
      id: "created",
      header: t("restriction.created"),
      cell: (row) => <span className="tabular">{time(row.created_at)}</span>,
    },
  ];
  return (
    <Screen
      crumb="nav.recommendations"
      title={t("recs.title")}
      lead={t("recs.lead")}
      back={{ href: "/app/ai", label: t("recs.back") }}
    >
      <Notice tone="warn" title={t("recs.scoreTitle")} testId="recs-score-note">
        {t("recs.scoreLead")}
      </Notice>
      <div className="w-56 max-w-full">
        <SelectField
          label={t("connector.state")}
          value={filters.state}
          onChange={(event) => {
            cursor.reset();
            setFilters({ state: event.target.value, after: "", rec: "" });
          }}
          testId="recs-state"
        >
          <option value="">{t("common.all")}</option>
          {STATES.map((item) => (
            <option key={item} value={item}>
              {label("recState", item)}
            </option>
          ))}
        </SelectField>
      </div>
      <ResourceView
        state={state}
        rows={5}
        isEmpty={(data) => (data.items ?? []).length === 0}
        empty={
          <EmptyState
            title={t("recs.emptyTitle")}
            lead={t("recs.emptyLead")}
            action={<TextLink href="/app/ai">{t("nav.ai")}</TextLink>}
            testId="recs-empty"
          />
        }
      >
        {(data) => (
          <>
            <DataTable
              label={t("recs.title")}
              columns={columns}
              rows={data.items ?? []}
              rowKey={(row) => row.id}
              selected={filters.rec === "" ? undefined : filters.rec}
              testId="recs-table"
            />
            <Pagination
              label={t("recs.pages")}
              summary={t("events.count", { n: (data.items ?? []).length })}
              onPrevious={cursor.previous}
              onNext={cursor.next(data.next)}
            />
          </>
        )}
      </ResourceView>
      <Drawer
        open={selected !== null}
        title={selected ? label("recKind", selected.kind) : ""}
        onClose={() => setFilters({ rec: "" })}
        testId="rec-drawer"
      >
        {selected ? <Detail key={selected.id} item={selected} onChanged={state.reload} /> : null}
      </Drawer>
    </Screen>
  );
}
