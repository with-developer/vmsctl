import { useState } from "react";
import { api } from "../lib/api";
import { useAsync, useDebounced, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, imagesAddress, parseImagesView } from "../lib/format";
import { useListAddress } from "../lib/listAddress";
import { Await, Empty, PageHeader, ResultCells, SearchBox, SignedBadge, Skeleton } from "../components/ui";
import type { HostSummary } from "../lib/types";
import { imageProfiles, useProfile } from "../lib/profile";
import { STALE_DAYS } from "./Overview";

/** Container images that CI pushed (ADR 0016): one row per image, its latest scan counted, with the tag and image ID of it. */
export function ImagesPage() {
  const { t } = useI18n();
  const now = useNow();
  const [q, setQ] = useState(() => parseImagesView(location.hash).q);
  useListAddress("images", { q }, (v) => setQ(v.q), parseImagesView, imagesAddress);
  const query = useDebounced(q, 250);
  const state = useAsync(() => api.hosts({ q: query, kind: "image", sort: "recent", limit: 200, staleDays: STALE_DAYS }), [query]);
  const { list, selected, select } = useProfile();
  return (
    <>
      <PageHeader title={t("images.title")} subtitle={t("images.subtitle")} />
      <section className="card flush" aria-label={t("images.title")}>
        <div className="toolbar">
          <SearchBox label={t("images.search")} value={q} onChange={setQ} />
        </div>
        <Await state={state} skeleton={<div className="pad"><Skeleton height={180} /></div>}>
          {(d) => {
            // images scanned with another profile have no result of this one: say which profiles they were scanned with, and switch
            const other = d.hosts.filter((h) => h.otherProfile).length;
            return (
              <>
                {other > 0 && (
                  <div className="card-note">
                    <span>{t("images.otherProfile", other)}</span>
                    {imageProfiles(list, selected).map((p) => (
                      <button key={p.id} className="compact" onClick={() => select(p.id)}>
                        {t("images.switch", { profile: p.id, n: p.images })}
                      </button>
                    ))}
                  </div>
                )}
                {d.hosts.length === 0 ? (
                  <Empty>{t("images.none")}</Empty>
                ) : (
                  <div className="table-wrap">
                    <table className="hosts">
                      <thead>
                        <tr>
                          <th>{t("images.title")}</th>
                          <th>{t("hosts.status")}</th>
                          <th className="num">{t("hosts.score")}</th>
                          <th>{t("hosts.lastScan")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.hosts.map((h) => (
                          <ImageRow key={h.id} image={h} now={now} />
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            );
          }}
        </Await>
      </section>
    </>
  );
}

function ImageRow({ image: h, now }: { image: HostSummary; now: number }) {
  const { t } = useI18n();
  return (
    <tr onClick={() => (location.hash = `#/images/${h.id}`)} className="clickable">
      <td>
        <a className="hostname" href={`#/images/${h.id}`} onClick={(e) => e.stopPropagation()}>
          {h.name}
        </a>{" "}
        {h.signed && <SignedBadge fingerprint={h.keyFingerprint} />}
        <div className="hostmeta muted small">
          {h.imageRef && <span className="mono">{h.imageRef}</span>}
          {h.imageDigest && (
            <span className="mono" title={h.imageDigest}>
              {h.imageDigest.slice(0, 19)}
            </span>
          )}
          {h.os && <span>{h.os}</span>}
        </div>
      </td>
      <ResultCells host={h} />
      <td className="last-scan">{ago(h.lastScanAt, now, t)}</td>
    </tr>
  );
}
