"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import { ErrorNotice, Loading } from "@/components/ui";
import { isApiError } from "@/lib/api/client";
import { api, onUnauthorized, setOrganization, writeCsrf } from "@/lib/api/browser";
import type { Membership, SessionView, SiteChoice } from "@/lib/api/types";

const ORG_STORE = "waf.org";
const SITE_STORE = "waf.site.";

interface SessionValue {
  view: SessionView;
  org: Membership | null;
  selectOrg: (id: string) => void;
  sites: SiteChoice[] | undefined;
  sitesError: unknown;
  sitesLoading: boolean;
  site: SiteChoice | null;
  selectSite: (id: string) => void;
  reloadSites: () => void;
  signOut: () => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

function remembered(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function remember(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    return;
  }
}

export function SessionProvider(props: { children: ReactNode }) {
  const { t } = useApp();
  const router = useRouter();
  const toSignIn = useCallback(() => {
    const next = window.location.pathname + window.location.search;
    writeCsrf(null);
    router.replace(`/login?next=${encodeURIComponent(next)}`);
  }, [router]);
  const session = useLoad("session", (signal) => api.auth.session(signal));
  const [orgChoice, setOrgChoice] = useState("");
  const [siteChoice, setSiteChoice] = useState("");

  useEffect(() => {
    onUnauthorized(toSignIn);
    return () => onUnauthorized(null);
  }, [toSignIn]);

  const sessionError = session.error;
  useEffect(() => {
    if (isApiError(sessionError) && (sessionError.status === 401 || sessionError.status === 403)) {
      toSignIn();
    }
  }, [sessionError, toSignIn]);

  const view = session.data;
  const memberships = view?.memberships;
  const org = useMemo(() => {
    if (!memberships || memberships.length === 0) {
      return null;
    }
    const wanted = orgChoice || remembered(ORG_STORE);
    return memberships.find((item) => item.organization_id === wanted) ?? memberships[0] ?? null;
  }, [memberships, orgChoice]);
  const orgId = org?.organization_id ?? null;
  setOrganization(orgId);

  const sites = useLoad(orgId === null ? null : `sites:${orgId}`, () => api.fleet.choices());
  const site = useMemo(() => {
    if (!sites.data || sites.data.length === 0 || orgId === null) {
      return null;
    }
    const wanted = siteChoice || remembered(SITE_STORE + orgId);
    return sites.data.find((item) => item.site.id === wanted) ?? sites.data[0] ?? null;
  }, [sites.data, siteChoice, orgId]);

  const selectOrg = useCallback((id: string) => {
    remember(ORG_STORE, id);
    setSiteChoice("");
    setOrgChoice(id);
  }, []);

  const selectSite = useCallback(
    (id: string) => {
      if (orgId !== null) {
        remember(SITE_STORE + orgId, id);
      }
      setSiteChoice(id);
    },
    [orgId],
  );

  const signOut = useCallback(async () => {
    try {
      await api.auth.logout();
    } finally {
      writeCsrf(null);
      router.replace("/login");
    }
  }, [router]);

  if (session.error !== undefined) {
    return (
      <main className="mx-auto max-w-xl p-6">
        <ErrorNotice error={session.error} />
      </main>
    );
  }
  if (!view) {
    return (
      <main className="mx-auto max-w-xl p-6">
        <Loading label={t("session.loading")} />
      </main>
    );
  }
  const value: SessionValue = {
    view,
    org,
    selectOrg,
    sites: sites.data,
    sitesError: sites.error,
    sitesLoading: sites.loading,
    site,
    selectSite,
    reloadSites: sites.reload,
    signOut,
  };
  return <SessionContext.Provider value={value}>{props.children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (value === null) {
    throw new Error("SessionProvider missing");
  }
  return value;
}
