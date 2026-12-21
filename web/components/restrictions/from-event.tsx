"use client";

import Link from "next/link";
import { useApp } from "@/components/app";
import { RESTRICTIONS } from "@/components/restrictions/parts";
import { useSession } from "@/components/session";
import { Badge } from "@/components/ui";
import { can } from "@/lib/permissions";
import { canRestrictFrom, endpointKind, restrictHref } from "@/lib/views/restriction-source";

interface SourceEvent {
  id: number;
  site_id: string;
  action: string;
  route_id: string;
  client_address: string;
}

export function RestrictFromEvent(props: { event: SourceEvent }) {
  const { t } = useApp();
  const { org, selectSite } = useSession();
  if (!can(org, "restriction.approve") || !canRestrictFrom(props.event)) {
    return null;
  }
  return (
    <div>
      <Link
        href={restrictHref(RESTRICTIONS, props.event)}
        prefetch={false}
        onClick={() => selectSite(props.event.site_id)}
        className="font-medium text-link underline underline-offset-2 hover:no-underline"
        data-testid="event-restrict-address"
      >
        {t("restriction.fromEvent")}
      </Link>
    </div>
  );
}

const ENDPOINT_TONES = { provider: "ok", override: "warn", custom: "info", unknown: "neutral" } as const;

export function EndpointBadge(props: { endpoint: string | undefined }) {
  const { label } = useApp();
  const kind = endpointKind(props.endpoint);
  return (
    <Badge tone={ENDPOINT_TONES[kind]} testId="target-endpoint" data={{ endpoint: kind }}>
      {label("endpoint", kind)}
    </Badge>
  );
}
