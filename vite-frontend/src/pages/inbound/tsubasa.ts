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

export function validTsubasaPassword(value: string): boolean {
  return /^[a-zA-Z0-9_-]{16,128}$/.test(value);
}

export function clientEndpoint(item: InboundApiItem): string | null {
  const raw = item.shareAddress || item.shareHost || item.nodeServerIp;
  const port = item.sharePort || item.port;

  return raw && validEndpoint(raw, port) ? `${bracketHost(raw)}:${port}` : null;
}

export function yamabikoLink(item: InboundApiItem): string | null {
  const { tsubasaMode, tsubasaTunAddr, password } = item.settings;
  const server = clientEndpoint(item);

  if (
    !item.enabled ||
    tsubasaMode !== "tun" ||
    !server ||
    !password ||
    !validTsubasaPassword(password)
  )
    return null;

  // Multi-client links carry the network, not the server's gateway address.
  const gateway = tsubasaTunAddr?.match(/^((?:\d{1,3}\.){3}1)\/24$/);

  if (!gateway || !validTsubasaHost(gateway[1])) return null;
  const [a, b] = gateway[1].split(".").map(Number);
  const privateSubnet =
    a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);

  if (!privateSubnet) return null;
  const network = gateway[1].slice(0, -1) + "0/24";

  return `tsubasa://${encodeURIComponent(password)}@${server}?ip=${encodeURIComponent(network)}&obfs=tls#${encodeURIComponent(item.name)}`;
}

export function tsubasaClientCommand(item: InboundApiItem): string | null {
  const endpoint = clientEndpoint(item);

  if (!endpoint || item.settings.tsubasaMode === "tun") return null;
  const server = endpoint.startsWith("[") ? `"${endpoint}"` : endpoint;
  const fec = item.settings.tsubasaFec === false ? "" : " -fec";

  return `tsubasa-client -listen 127.0.0.1:15301 -server ${server}${fec}`;
}
