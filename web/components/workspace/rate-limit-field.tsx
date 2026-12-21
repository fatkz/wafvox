"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { Checkbox } from "@/components/kit";
import { useToast } from "@/components/toast";
import { Button, ErrorNotice, FieldRow, SelectField, TextField } from "@/components/ui";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { PolicyDraft, PolicyRoute } from "@/lib/api/types";

const MAX_REQUESTS = 100000;
const MAX_WINDOW = 86400;
const DEFAULT = { requests: 100, window_seconds: 60, key: "address" };

function whole(text: string, max: number): number | null {
  const value = text.trim();
  return /^[0-9]{1,6}$/.test(value) && Number(value) >= 1 && Number(value) <= max ? Number(value) : null;
}

export function RateLimitField(props: {
  site: string;
  draft: PolicyDraft;
  route: PolicyRoute;
  editable: boolean;
  onChanged: () => void;
}) {
  const { t } = useApp();
  const toast = useToast();
  const saved = props.route.rate_limit ?? null;
  const [enabled, setEnabled] = useState(saved !== null);
  const [requests, setRequests] = useState(String((saved ?? DEFAULT).requests));
  const [seconds, setSeconds] = useState(String((saved ?? DEFAULT).window_seconds));
  const [key, setKey] = useState((saved ?? DEFAULT).key);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const count = whole(requests, MAX_REQUESTS);
  const span = whole(seconds, MAX_WINDOW);
  const next =
    enabled && count !== null && span !== null ? { requests: count, window_seconds: span, key } : null;
  const valid = !enabled || next !== null;
  const dirty =
    enabled !== (saved !== null) ||
    (next !== null &&
      saved !== null &&
      (next.requests !== saved.requests ||
        next.window_seconds !== saved.window_seconds ||
        next.key !== saved.key));
  const locked = !props.editable || busy;

  async function save() {
    setBusy(true);
    setError(undefined);
    try {
      await api.policy.putRoute(props.site, props.draft.revision, {
        ...props.route,
        rate_limit: next ?? undefined,
      });
      toast("ok", t(next === null ? "endpoints.rateLimitRemoved" : "endpoints.rateLimitSaved"));
      props.onChanged();
    } catch (failure) {
      setError(failure);
      if (isApiError(failure, "DRAFT_CHANGED")) {
        props.onChanged();
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-3 rounded-lg border border-line p-3" data-testid="rate-limit-field">
      <div className="flex flex-col gap-1">
        <Checkbox
          checked={enabled}
          disabled={locked}
          onChange={setEnabled}
          label={<span className="font-medium">{t("endpoints.rateLimitEnabled")}</span>}
          testId="rate-limit-toggle"
        />
        {enabled ? <p className="text-xs text-muted">{t("endpoints.rateLimitHint")}</p> : null}
      </div>
      <ErrorNotice error={error} testId="rate-limit-error" />
      {enabled ? (
        <FieldRow className="sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(9.5rem,1.4fr)]">
          <TextField
            label={t("endpoints.rateLimitRequests")}
            inputMode="numeric"
            value={requests}
            maxLength={6}
            disabled={locked}
            error={
              count === null
                ? t("endpoints.rateLimitRequestsError", { min: 1, max: MAX_REQUESTS })
                : undefined
            }
            onChange={(event) => setRequests(event.target.value)}
            testId="rate-limit-requests"
          />
          <TextField
            label={t("endpoints.rateLimitWindow")}
            inputMode="numeric"
            value={seconds}
            maxLength={5}
            disabled={locked}
            error={
              span === null ? t("endpoints.rateLimitWindowError", { min: 1, max: MAX_WINDOW }) : undefined
            }
            onChange={(event) => setSeconds(event.target.value)}
            testId="rate-limit-window"
          />
          <SelectField
            label={t("endpoints.rateLimitKey")}
            value={key}
            disabled={locked}
            onChange={(event) => setKey(event.target.value)}
            testId="rate-limit-key"
          >
            <option value="address">{t("endpoints.rateLimitKeyAddress")}</option>
            <option value="session">{t("endpoints.rateLimitKeySession")}</option>
          </SelectField>
        </FieldRow>
      ) : null}
      {props.editable ? (
        <div className="flex min-h-9 flex-wrap items-center gap-3">
          <Button
            busy={busy}
            disabled={!dirty || !valid}
            onClick={() => void save()}
            data-testid="rate-limit-save"
          >
            {t("endpoints.rateLimitSave")}
          </Button>
          {dirty ? (
            <span className="text-xs text-muted" data-testid="rate-limit-unsaved">
              {t("endpoints.rateLimitUnsaved")}
            </span>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
