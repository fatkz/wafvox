"use client";

import { useCallback, useState } from "react";
import { useApp } from "@/components/app";
import {
  Button,
  Card,
  ErrorNotice,
  FieldRow,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { DesignerRules, Simulation, DesignerSample, DesignerMock, Step } from "@/lib/api/types";

function StepView(props: { step: Step; index: number }) {
  const { step, index } = props;
  return (
    <div className="rounded border border-line bg-surface-alt p-3 text-xs" data-testid={`step-${index}`}>
      <div className="mb-1 font-semibold text-fg">
        {step.operation}: {step.method} {step.url}
      </div>
      {step.headers ? (
        <pre className="mb-1 overflow-x-auto whitespace-pre-wrap text-muted">
          {Object.entries(step.headers)
            .map(([k, v]) => `${k}: ${v}`)
            .join("\n")}
        </pre>
      ) : null}
      {step.body !== undefined && step.body !== null ? (
        <pre className="overflow-x-auto whitespace-pre-wrap text-muted">
          {typeof step.body === "string" ? step.body : JSON.stringify(step.body, null, 2)}
        </pre>
      ) : null}
      {step.note ? <p className="mt-1 text-muted">{step.note}</p> : null}
    </div>
  );
}

function SimulationView(props: { simulation: Simulation }) {
  const { t } = useApp();
  const sim = props.simulation;
  return (
    <Card labelledBy="simulation-title">
      <h3 id="simulation-title" className="mb-3 text-sm font-semibold text-fg">
        {t("designer.simulateTitle")}
      </h3>
      <dl className="mb-3 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
        <dt className="font-medium text-muted">{t("designer.operation")}</dt>
        <dd className="text-fg" data-testid="sim-operation">
          {sim.operation}
        </dd>
        <dt className="font-medium text-muted">{t("designer.verdict")}</dt>
        <dd className="text-fg" data-testid="sim-verdict">
          {sim.verdict}
        </dd>
        <dt className="font-medium text-muted">{t("designer.code")}</dt>
        <dd className="font-mono text-fg" data-testid="sim-code">
          {sim.code}
        </dd>
        <dt className="font-medium text-muted">{t("designer.evidence")}</dt>
        <dd className="text-fg">{sim.evidence}</dd>
        {sim.remote_id ? (
          <>
            <dt className="font-medium text-muted">{t("designer.remoteId")}</dt>
            <dd className="font-mono text-fg">{sim.remote_id}</dd>
          </>
        ) : null}
        {sim.state ? (
          <>
            <dt className="font-medium text-muted">{t("designer.state")}</dt>
            <dd className="font-mono text-fg">{sim.state}</dd>
          </>
        ) : null}
        {sim.follow_up ? (
          <>
            <dt className="font-medium text-muted">{t("designer.followUp")}</dt>
            <dd className="text-fg">{sim.follow_up}</dd>
          </>
        ) : null}
      </dl>
      <h4 className="mb-2 text-xs font-medium text-muted">{t("designer.requests")}</h4>
      {sim.requests.length === 0 ? (
        <p className="text-xs text-muted">{t("designer.noRequests")}</p>
      ) : (
        <div className="flex flex-col gap-2">
          {sim.requests.map((step, index) => (
            <StepView key={index} step={step} index={index} />
          ))}
        </div>
      )}
    </Card>
  );
}

export function DesignerPanel(props: {
  provider: string;
  template: unknown;
  onUpdate?: (template: unknown) => void;
}) {
  const { t } = useApp();
  const [rules, setRules] = useState<DesignerRules | null>(null);
  const [validResult, setValidResult] = useState<{ valid: boolean; error?: string; sha256?: string } | null>(
    null,
  );
  const [simulation, setSimulation] = useState<Simulation | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [operation, setOperation] = useState("ban");
  const [mockStatus, setMockStatus] = useState("201");
  const [mockBody, setMockBody] = useState('{"data":{"id":"r-1001"}}');
  const [sampleIp, setSampleIp] = useState("");
  const [sampleReason, setSampleReason] = useState("");
  const [sampleTtl, setSampleTtl] = useState("");
  const [sampleRemoteId, setSampleRemoteId] = useState("");
  const [importText, setImportText] = useState("");

  const loadRules = useCallback(async () => {
    setBusy(true);
    setFailure(undefined);
    try {
      setRules(await api.designer.rules());
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }, []);

  async function validate() {
    setBusy(true);
    setFailure(undefined);
    try {
      setValidResult(await api.designer.validate(props.provider, props.template));
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  async function simulate() {
    setBusy(true);
    setFailure(undefined);
    try {
      const sample: DesignerSample = {};
      if (sampleIp) sample.ip = sampleIp;
      if (sampleReason) sample.reason_code = sampleReason;
      if (sampleTtl) sample.ttl_seconds = Number(sampleTtl);
      if (sampleRemoteId) sample.remote_id = sampleRemoteId;
      const mock: DesignerMock = { status: Number(mockStatus) };
      if (mockBody.trim()) {
        try {
          mock.body = JSON.parse(mockBody);
        } catch {
          mock.body = null;
        }
      }
      setSimulation(await api.designer.simulate(props.template, operation, sample, mock));
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  async function exportTemplate() {
    setBusy(true);
    setFailure(undefined);
    try {
      const packed = await api.designer.exportTemplate(props.provider, props.template);
      const blob = new Blob([JSON.stringify(packed, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "template.json";
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  async function importTemplate() {
    setBusy(true);
    setFailure(undefined);
    try {
      const doc = JSON.parse(importText);
      const result = await api.designer.importTemplate(doc);
      props.onUpdate?.(result.template);
      setValidResult({ valid: true, sha256: result.sha256 });
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4" data-testid="designer-panel">
      <div className="flex flex-wrap gap-2">
        <Button busy={busy} onClick={() => void validate()} data-testid="designer-validate">
          {t("designer.validate")}
        </Button>
        <Button busy={busy} onClick={() => void exportTemplate()} data-testid="designer-export">
          {t("designer.export")}
        </Button>
        <Button busy={busy} onClick={() => void loadRules()} data-testid="designer-rules">
          {t("designer.rules")}
        </Button>
      </div>
      <ErrorNotice error={failure} testId="designer-error" />
      {validResult ? (
        <Notice tone={validResult.valid ? "ok" : "bad"} testId="designer-valid">
          {validResult.valid ? t("designer.valid") : `${t("designer.invalid")} ${validResult.error ?? ""}`}
        </Notice>
      ) : null}
      {rules ? (
        <Card labelledBy="rules-title">
          <h3 id="rules-title" className="mb-2 text-sm font-semibold text-fg">
            {t("designer.rules")}
          </h3>
          <pre className="max-h-60 overflow-auto text-xs text-muted">{JSON.stringify(rules, null, 2)}</pre>
        </Card>
      ) : null}
      <Card labelledBy="simulate-title">
        <h3 id="simulate-title" className="mb-3 text-sm font-semibold text-fg">
          {t("designer.simulate")}
        </h3>
        <FieldRow className="sm:grid-cols-2">
          <SelectField
            label={t("designer.operation")}
            value={operation}
            onChange={(e) => setOperation(e.target.value)}
            testId="sim-op"
          >
            {["ban", "status", "unban", "probe"].map((op) => (
              <option key={op} value={op}>
                {op}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("designer.mockStatus")}
            value={mockStatus}
            onChange={(e) => setMockStatus(e.target.value)}
            testId="sim-status"
          />
          <TextAreaField
            label={t("designer.mockBody")}
            value={mockBody}
            rows={3}
            cell="sm:col-span-2"
            onChange={(e) => setMockBody(e.target.value)}
            testId="sim-body"
          />
          <TextField
            label={t("designer.sampleIp")}
            value={sampleIp}
            onChange={(e) => setSampleIp(e.target.value)}
            testId="sim-sample-ip"
          />
          <TextField
            label={t("designer.sampleReason")}
            value={sampleReason}
            onChange={(e) => setSampleReason(e.target.value)}
            testId="sim-sample-reason"
          />
          <TextField
            label={t("designer.sampleTtl")}
            value={sampleTtl}
            onChange={(e) => setSampleTtl(e.target.value)}
            testId="sim-sample-ttl"
          />
          <TextField
            label={t("designer.sampleRemoteId")}
            value={sampleRemoteId}
            onChange={(e) => setSampleRemoteId(e.target.value)}
            testId="sim-sample-remote-id"
          />
        </FieldRow>
        <div className="mt-3">
          <Button variant="primary" busy={busy} onClick={() => void simulate()} data-testid="sim-run">
            {t("designer.simulate")}
          </Button>
        </div>
      </Card>
      {simulation ? <SimulationView simulation={simulation} /> : null}
      <Card labelledBy="import-title">
        <h3 id="import-title" className="mb-3 text-sm font-semibold text-fg">
          {t("designer.importTitle")}
        </h3>
        <TextAreaField
          label={t("designer.import")}
          value={importText}
          rows={4}
          onChange={(e) => setImportText(e.target.value)}
          testId="designer-import-text"
        />
        <div className="mt-2">
          <Button busy={busy} onClick={() => void importTemplate()} data-testid="designer-import-btn">
            {t("designer.import")}
          </Button>
        </div>
      </Card>
    </div>
  );
}
