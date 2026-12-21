export interface RestrictionSource {
  event: string;
  address: string;
  route: string;
}

export type EndpointKind = "provider" | "override" | "custom" | "unknown";

const EVENT = /^[1-9][0-9]{0,17}$/;
const ROUTE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const ADDRESS = /^[0-9a-fA-F:.]{2,45}$/;

interface SourceEvent {
  id: number;
  action: string;
  route_id: string;
  client_address: string;
}

export function canRestrictFrom(event: SourceEvent): boolean {
  return (
    Number.isSafeInteger(event.id) &&
    event.id > 0 &&
    event.action !== "allow" &&
    ADDRESS.test(event.client_address)
  );
}

export function restrictHref(base: string, event: SourceEvent): string {
  const query = new URLSearchParams({ event: String(event.id) });
  if (ADDRESS.test(event.client_address)) {
    query.set("address", event.client_address);
  }
  if (ROUTE.test(event.route_id)) {
    query.set("route", event.route_id);
  }
  return `${base}/new?${query.toString()}`;
}

export function parseSource(params: { get(name: string): string | null }): RestrictionSource | null {
  const event = params.get("event") ?? "";
  if (!EVENT.test(event)) {
    return null;
  }
  const address = params.get("address") ?? "";
  const route = params.get("route") ?? "";
  return { event, address: ADDRESS.test(address) ? address : "", route: ROUTE.test(route) ? route : "" };
}

export function endpointKind(value: string | undefined): EndpointKind {
  return value === "provider" || value === "override" || value === "custom" ? value : "unknown";
}
