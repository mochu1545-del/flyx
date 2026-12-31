import type { InboundApiItem, InboundShareEntry } from "@/api/types";

import axios from "axios";
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import toast from "react-hot-toast";
import { Copy, QrCode } from "lucide-react";

import { copyWithToast } from "@/utils/clipboard";
import { getInboundShare } from "@/api";
import { useI18n } from "@/i18n";
import {
  clientEndpoint,
  tsubasaClientCommand,
  yamabikoLink,
} from "@/pages/inbound/tsubasa";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Chip } from "@/shadcn-bridge/heroui/chip";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";

const modalBase = "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden";

export async function copyText(text: string, label = "已复制") {
  await copyWithToast(text, label);
}

/** The panel origin the browser talks to, so links work behind a proxy. */
export function panelOrigin(): string {
  const base = axios.defaults.baseURL || "";

  try {
    return new URL(base, window.location.origin).origin;
  } catch {
    return window.location.origin;
  }
}

export function QrImage({ text, size = 220 }: { text: string; size?: number }) {
  const [src, setSrc] = useState("");

  useEffect(() => {
    let alive = true;

    QRCode.toDataURL(text, {
      margin: 1,
      width: size,
      errorCorrectionLevel: "M",
    })
      .then((url) => alive && setSrc(url))
      .catch(() => alive && setSrc(""));

    return () => {
      alive = false;
    };
  }, [text, size]);

  if (!src) {
    return (
      <div
        className="flex items-center justify-center text-xs text-default-500 bg-default-100 rounded-xl"
        style={{ width: size, height: size }}
      >
        内容过长，无法生成二维码
      </div>
    );
  }

  return (
    <img
      alt="二维码"
      className="rounded-xl bg-white p-2"
      height={size}
      src={src}
      width={size}
    />
  );
}

type ShareEntry = Pick<InboundShareEntry, "kind" | "name"> & {
  endpoint: string;
} & ({ uri: string; conf?: string } | { surge: string } | { command: string });

function ShareEntryCard({ entry }: { entry: ShareEntry }) {
  const { t } = useI18n();
  const [qrUri, setQrUri] = useState<string | null>(null);
  const showQr = "uri" in entry && qrUri === entry.uri;
  const config = "uri" in entry && entry.conf;
  const [asConf, setAsConf] = useState(Boolean(config));
  const [text, copyLabel, copied] =
    asConf && config
      ? [config, "复制配置", "WireGuard 配置已复制"]
      : "uri" in entry
        ? [entry.uri, t("复制链接"), t("链接已复制")]
        : "command" in entry
          ? [entry.command, t("复制命令"), t("已复制")]
          : [entry.surge, "复制 Surge 配置", "Surge 配置行已复制"];

  return (
    <div className="rounded-lg border border-divider p-4 space-y-3">
      <div className="min-w-0">
        <div className="flex items-center gap-2 min-w-0">
          <Chip
            color={entry.kind === "relay" ? "secondary" : "primary"}
            size="sm"
            variant="flat"
          >
            {t(entry.kind === "relay" ? "中转" : "直连")}
          </Chip>
          <span className="font-medium truncate">{entry.name}</span>
        </div>
        <p className="text-xs text-default-500 font-mono mt-1 break-all">
          {entry.endpoint}
        </p>
      </div>

      {config && (
        <div className="grid grid-cols-2 gap-1 rounded-xl bg-default-100 p-1 text-sm">
          {[
            [true, "配置文件"],
            [false, "分享链接"],
          ].map(([conf, label]) => (
            <button
              key={String(conf)}
              className={`rounded-lg py-1 ${asConf === conf ? "bg-background font-medium shadow-sm" : "text-default-500"}`}
              type="button"
              onClick={() => setAsConf(Boolean(conf))}
            >
              {label}
            </button>
          ))}
        </div>
      )}
      <pre className="text-xs font-mono whitespace-pre-wrap break-all rounded-xl bg-default-100 p-3 max-h-32 overflow-y-auto select-all">
        {text}
      </pre>

      <div className="flex gap-2">
        <Button
          className="flex-1"
          color="primary"
          startContent={<Copy className="w-4 h-4" />}
          onPress={() => copyText(text, copied)}
        >
          {copyLabel}
        </Button>
        {"uri" in entry && (
          <Button
            isIconOnly
            aria-expanded={showQr}
            aria-label={t("二维码")}
            variant={showQr ? "solid" : "flat"}
            onPress={() => setQrUri(showQr ? null : entry.uri)}
          >
            <QrCode className="w-4 h-4" />
          </Button>
        )}
      </div>

      {"surge" in entry && (
        <p className="text-xs text-default-500">
          Snell 没有通用分享链接，粘贴到 Surge 配置的 [Proxy] 段，或使用 Surge
          订阅。
        </p>
      )}
      {asConf && (
        <p className="text-xs text-default-500">
          WireGuard 官方 App 扫码或导入配置即可；v2rayN、Clash
          等用分享链接或订阅
        </p>
      )}
      {showQr && (
        <div className="flex justify-center">
          <QrImage key={asConf ? "conf" : "uri"} text={text} />
        </div>
      )}
    </div>
  );
}

function tsubasaShare(
  item: InboundApiItem,
): { entry: ShareEntry; subtitle: string } | { error: string } {
  const tun = item.settings.tsubasaMode === "tun";
  const endpoint = clientEndpoint(item);
  const text = tun ? yamabikoLink(item) : tsubasaClientCommand(item);

  if (!endpoint || !text) {
    if (!tun)
      return { error: "无法生成命令，请编辑入站并检查客户端入口地址与端口。" };
    if (!item.enabled) return { error: "请先启用此入站，再导入 Yamabiko。" };
    if (!item.settings.tsubasaTunAddr)
      return { error: "尚未分配 TUN 地址，请检查节点状态并刷新。" };

    return {
      error: "无法生成链接，请检查客户端入口地址、端口、TUN 地址和密码。",
    };
  }

  return {
    entry: {
      kind: "direct",
      name: item.name,
      endpoint,
      ...(tun ? { uri: text } : { command: text }),
    },
    subtitle: tun
      ? "复制链接或扫码导入 Yamabiko。链接含密码，只分享给可信的人。"
      : "先在“参数”中复制密码，在客户端设置 TSUBASA_PASSWORD 后运行命令。",
  };
}

function ProxyShareEntries({ item }: { item: InboundApiItem }) {
  const [result, setResult] = useState<{
    item: InboundApiItem;
    entries: InboundShareEntry[];
  }>();

  useEffect(() => {
    let active = true;

    getInboundShare(item.id).then((res) => {
      if (!active) return;
      if (res.code !== 0) toast.error(res.msg || "获取分享链接失败");
      setResult({ item, entries: res.code === 0 ? res.data || [] : [] });
    });

    return () => {
      active = false;
    };
  }, [item]);

  if (result?.item !== item)
    return <p className="text-sm text-default-500">加载中...</p>;
  if (result.entries.length === 0) {
    return (
      <p className="text-sm text-default-500">
        没有可分享的地址：入站仅监听本机或设置了仅中转，但还没有对接中转。
      </p>
    );
  }

  return result.entries.map(({ name, kind, host, port, uri, conf, surge }) => (
    <ShareEntryCard
      key={`${kind}-${host}-${port}`}
      entry={{
        name,
        kind,
        endpoint: `${host}:${port}`,
        ...(uri ? { uri, conf } : { surge }),
      }}
    />
  ));
}

export function ShareModal({
  item,
  onClose,
}: {
  item: InboundApiItem | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const local = item?.protocol === "tsubasa" ? tsubasaShare(item) : null;
  const subtitle = !local
    ? "复制链接或扫码导入 v2rayN、Shadowrocket、NekoBox 等客户端；Surge 请使用订阅"
    : "subtitle" in local
      ? t(local.subtitle)
      : null;

  return (
    <Modal
      classNames={{ base: modalBase }}
      isOpen={Boolean(item)}
      placement="center"
      scrollBehavior="inside"
      size="lg"
      onOpenChange={(open) => !open && onClose()}
    >
      <ModalContent>
        {() => (
          <>
            <ModalHeader closable className="flex flex-col gap-1">
              <h2 className="text-lg font-bold break-all">
                {t("分享")} · {item?.name}
              </h2>
              {subtitle && (
                <p className="text-small text-default-500">{subtitle}</p>
              )}
            </ModalHeader>
            <ModalBody>
              <div className="space-y-3">
                {item &&
                  (!local ? (
                    <ProxyShareEntries item={item} />
                  ) : "error" in local ? (
                    <p className="text-sm text-warning">{t(local.error)}</p>
                  ) : (
                    <ShareEntryCard
                      key={`${item.id}-${item.updatedTime}`}
                      entry={local.entry}
                    />
                  ))}
              </div>
            </ModalBody>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
