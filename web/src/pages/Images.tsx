import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useAsync, useDebounced, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { imageTag, imagesAddress, parseImagesView, shortDigest } from "../lib/format";
import { useListAddress } from "../lib/listAddress";
import { Await, Command, Empty, NoMatch, PageHeader, ResultCells, ResultHeads, RowsSkeleton, SearchBox, SignedBadge } from "../components/ui";
import type { HostSummary } from "../lib/types";
import { imageProfiles, useProfile } from "../lib/profile";
import { STALE_DAYS } from "./Overview";

const PAGE = 50;

/** Container images that CI pushed (ADR 0016): one row per image, its latest scan counted, with the tag and image ID of it. */
export function ImagesPage() {
  const { t } = useI18n();
  const now = useNow();
  const [q, setQ] = useState(() => parseImagesView(location.hash).q);
  useListAddress("images", { q }, (v) => setQ(v.q), parseImagesView, imagesAddress);
  const query = useDebounced(q, 250);
  const [pages, setPages] = useState(1);
  useEffect(() => setPages(1), [query]);
  const state = useAsync(async () => {
    const list = await api.firstHosts({ q: query, kind: "image", sort: "recent", staleDays: STALE_DAYS }, PAGE * pages);
    return { ...list, searched: query !== "" }; // while the next answer loads, this one is shown: what it says is about its own search
  }, [query, pages]);
  const { list, selected, select } = useProfile();
  return (
    <>
      <PageHeader title={t("images.title")} />
      <section className="card flush" aria-label={t("images.title")}>
        <div className="toolbar">
          <SearchBox label={t("images.search")} value={q} onChange={setQ} />
        </div>
        <Await state={state} skeleton={<RowsSkeleton rows={6} phone={93} head={27} />}>
          {(d) => {
            if (d.hosts.length === 0) return d.searched ? <NoMatch text={t("images.noMatch")} onClear={() => setQ("")} /> : (
                <Empty>
                  <p>{t("images.none")}</p>
                  <Command text={`VMSCTL_TOKEN=hlt_ing_… vmsctl scan --image-tar app.tar --push ${location.origin}`} />
                </Empty>
              );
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
                <div className="table-wrap">
                  <table className="hosts">
                    <thead>
                      <tr>
                        <th scope="col">{t("host.image")}</th>
                        <th scope="col">{t("images.about")}</th>
                        <ResultHeads />
                      </tr>
                    </thead>
                    <tbody>
                      {d.hosts.map((h) => (
                        <ImageRow key={h.id} image={h} now={now} />
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="tablefoot">
                  <span>{t("images.showing", { n: d.hosts.length, total: d.total })}</span>
                  {d.hosts.length < d.total && <button onClick={() => setPages((p) => p + 1)}>{t("hosts.more")}</button>}
                </div>
              </>
            );
          }}
        </Await>
      </section>
    </>
  );
}

function ImageRow({ image: h, now }: { image: HostSummary; now: number }) {
  return (
    <tr onClick={() => (location.hash = `#/images/${h.id}`)} className="clickable">
      <td className="name-cell">
        <a className="hostname" href={`#/images/${h.id}`} onClick={(e) => e.stopPropagation()}>
          {h.name}
        </a>
        {h.signed && <SignedBadge fingerprint={h.keyFingerprint} bare />}
      </td>
      <td className="about-cell">
        <div className="hostmeta">
          <span className="mono image-tag" title={h.imageRef}>
            {imageTag(h.name, h.imageRef)}
          </span>
          {h.imageDigest && (
            <span className="mono" title={h.imageDigest}>
              {shortDigest(h.imageDigest)}
            </span>
          )}
          {h.os && <span title={h.os}>{h.os}</span>}
        </div>
      </td>
      <ResultCells host={h} now={now} />
    </tr>
  );
}
