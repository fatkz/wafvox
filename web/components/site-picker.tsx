"use client";

import { useApp } from "@/components/app";
import { useSession } from "@/components/session";
import { Badge, ErrorNotice, FieldAction, FieldRow, Loading, Notice, SelectField } from "@/components/ui";

export function SitePicker() {
  const { t } = useApp();
  const { org, sites, sitesError, sitesLoading, site, selectSite } = useSession();
  if (org === null) {
    return <Notice tone="warn" title={t("shell.noOrganization")} testId="no-organization" />;
  }
  if (sitesError !== undefined) {
    return <ErrorNotice error={sitesError} testId="sites-error" />;
  }
  if (sitesLoading || sites === undefined) {
    return <Loading label={t("site.loading")} />;
  }
  if (sites.length === 0 || site === null) {
    return (
      <Notice tone="warn" title={t("site.empty")} testId="no-sites">
        {t("site.emptyLead")}
      </Notice>
    );
  }
  return (
    <FieldRow className="sm:grid-cols-[minmax(0,28rem)_auto]">
      <SelectField
        label={t("site.label")}
        value={site.site.id}
        onChange={(event) => selectSite(event.target.value)}
        testId="site-picker"
      >
        {sites.map((item) => (
          <option key={item.site.id} value={item.site.id}>
            {`${item.site.name} · ${item.site.hostname} · ${item.project.name} / ${item.environment.name}`}
          </option>
        ))}
      </SelectField>
      <FieldAction>
        <Badge tone="neutral" testId="site-host">
          {site.site.hostname}
        </Badge>
        <Badge tone={site.site.verified ? "ok" : "warn"}>
          {site.site.verified ? t("site.verified") : t("site.unverified")}
        </Badge>
      </FieldAction>
    </FieldRow>
  );
}
