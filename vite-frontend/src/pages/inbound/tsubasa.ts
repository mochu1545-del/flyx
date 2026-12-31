import type { InboundApiItem } from "@/api/types";

function bracketHost(raw: string): string {
  return raw.includes(":") && !raw.startsWith("[") ? `[${raw}]` : raw;
}

export function validTsubasaHost(raw: string): boolean {
  const host = bracketHost(raw);
  const ipv6 = /^\[[0-9a-f:.]+\]$/i.test(host);
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

  if (
    !ipv6 &&
    (host.length > 253 ||
      !host
        .replace(/\.$/, "")
        .split(".")
        .every((part) => label.test(part)))
  ) {
    return false;
  }

  try {
    const parsed = new URL(`http://${host}`);

    return ipv6 || parsed.hostname === host.toLowerCase();
  } catch {
    return false;
  }
}

function validEndpoint(host: string, port: number): boolean {
  return (
    Number.isInteger(port) &&
    port > 0 &&
    port <= 65535 &&
    validTsubasaHost(host)
  );
}

export function validTsubasaUpstream(value: string): boolean {
  const parts = value.trim().match(/^(\[[^\]]+\]|[^:]+):(\d{1,5})$/);

  return Boolean(parts && validEndpoint(parts[1], Number(parts[2])));
}

export function tsubasaClientCommand(item: InboundApiItem): string | null {
  const raw = item.shareAddress || item.shareHost || item.nodeServerIp;

  if (!raw) return null;

  const port = item.sharePort || item.port;

  if (!validEndpoint(raw, port)) return null;

  const host = bracketHost(raw);
  const server = host.startsWith("[") ? `"${host}:${port}"` : `${host}:${port}`;
  const fec = item.settings.tsubasaFec === false ? "" : " -fec";

  return `tsubasa-client -listen 127.0.0.1:15301 -server ${server}${fec}`;
}
