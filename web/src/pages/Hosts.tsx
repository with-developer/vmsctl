import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useAsync, useDebounced, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, hostsAddress, parseHostsView } from "../lib/format";
import type { HostFilter, HostSort } from "../lib/format";
import { useListAddress } from "../lib/listAddress";
import { AgentTag, Await, Empty, ExportLink, HostMeta, ImagesOnly, NoResults, PageHeader, ResultCells, SearchBox, SelectField, SignedBadge, Skeleton, Tag } from "../components/ui";
import { imagesOnly, useProfile } from "../lib/profile";
import type { HostSummary } from "../lib/types";
import { STALE_DAYS } from "./Overview";

type Filter = HostFilter;
type Sort = HostSort;
const PAGE = 50;

export function HostsPage() {
  const { t } = useI18n();
  const now = useNow();
  const [initial] = useState(() => parseHostsView(location.hash));
  const [q, setQ] = useState(initial.q);
  const [filter, setFilter] = useState<Filter>(initial.filter);
  const [sort, setSort] = useState<Sort>(initial.sort);
  const [label, setLabel] = useState(initial.label); // "key=value": only the hosts with that label
  const [pages, setPages] = useState(1);
  const { list, selected } = useProfile();
  // The filters are in the address (#/hosts?status=failing&label=env%3Dprod).
  useListAddress(
    "hosts",
    { q, filter, sort, label },
    (v) => {
      setQ(v.q);
      setFilter(v.filter);
      setSort(v.sort);
      setLabel(v.label);
    },
    parseHostsView,
    hostsAddress,
  );
  const query = useDebounced(q, 250);
  useEffect(() => setPages(1), [query, filter, sort, label]);
  const params = { q: query, status: filter, sort, label, staleDays: STALE_DAYS };
  // One request for everything shown so far: the server sorts the whole fleet, not a page of it.
  const state = useAsync(() => api.hosts({ ...params, limit: PAGE * pages, offset: 0 }), [query, filter, sort, label, pages]);

  const filters: [Filter, string][] = [
    ["", t("hosts.all")],
    ["failing", t("hosts.failing")],
    ["stale", t("hosts.stale")],
  ];
  const sorts: [Sort, string][] = [
    ["name", t("hosts.sortName")],
    ["score", t("hosts.score")],
    ["last", t("hosts.lastScan")],
  ];

  return (
    <>
      <PageHeader title={t("hosts.title")} subtitle={t("hosts.subtitle")} />
      <section className="card flush" aria-label={t("hosts.title")}>
        <div className="toolbar">
          <SearchBox label={t("hosts.search")} value={q} onChange={setQ} />
          <div className="segmented" role="group" aria-label={t("filter.show")}>
            {filters.map(([value, text]) => (
              <button key={value} aria-pressed={filter === value} onClick={() => setFilter(value)}>
                {text}
              </button>
            ))}
          </div>
          <SelectField label={t("hosts.sortBy")} value={sort} options={sorts} onChange={(v) => setSort(v as Sort)} />
          {label && (
            <button className="tag" onClick={() => setLabel("")} title={t("hosts.clearLabel")}>
              {label} ×
            </button>
          )}
          {/* the export has the hosts these filters list: none, only its header row (the shown answer can be of the filters before) */}
          {!DEMO && <ExportLink href={api.hostsCSV(params)} empty={!state.loading && state.data?.total === 0} />}
        </div>
        <Await state={state} skeleton={<div className="pad"><Skeleton height={220} /></div>}>
          {(d) => {
            // no host listed has a result of the profile (they scanned with another one), as the profile list says
            const images = imagesOnly(list, selected) && d.hosts.every((h) => h.otherProfile);
            // no host at all, rather than none that matches: nothing has reported yet, or only images have
            const none = d.total === 0 && !query && !filter && !label;
            if (none) return images ? <Empty><ImagesOnly text={t("hosts.imagesOnly")} /></Empty> : <NoResults />;
            return (
              <>
                {images && (
                  <p className="card-note">
                    <ImagesOnly text={t("hosts.imagesOnly")} />
                  </p>
                )}
                {d.hosts.length === 0 ? (
                  <Empty>{t("hosts.none")}</Empty>
                ) : (
                  <div className="table-wrap">
                    <table className="hosts">
                      <thead>
                        <tr>
                          <th>{t("hosts.name")}</th>
                          <th>{t("hosts.status")}</th>
                          <th className="num">{t("hosts.score")}</th>
                          <th>{t("hosts.lastScan")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.hosts.map((h) => (
                          <HostRow key={h.id} host={h} now={now} onLabel={setLabel} />
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                <div className="tablefoot">
                  <span>{t("hosts.showing", { n: d.hosts.length, total: d.total })}</span>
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

function HostRow({ host: h, now, onLabel }: { host: HostSummary; now: number; onLabel: (label: string) => void }) {
  const { t } = useI18n();
  return (
    <tr onClick={() => (location.hash = `#/hosts/${h.id}`)} className="clickable">
      <td>
        <a className="hostname" href={`#/hosts/${h.id}`} onClick={(e) => e.stopPropagation()}>
          {h.name}
        </a>{" "}
        {h.signed && <SignedBadge fingerprint={h.keyFingerprint} />}
        {h.agentOnline && <AgentTag text={t("hosts.agent")} help={t("hosts.agentHelp")} />}
        <HostMeta
          os={h.os}
          labels={h.labels}
          chip={(label) => (
            <button
              className="tag"
              title={t("hosts.filterLabel", { label })}
              onClick={(e) => {
                e.stopPropagation(); // the row opens the host: the label filters the list
                onLabel(label);
              }}
            >
              {label}
            </button>
          )}
        />
      </td>
      <ResultCells host={h} />
      <td className="last-scan">
        {ago(h.lastScanAt, now, t)} {h.stale && <Tag>{t("stale")}</Tag>}
      </td>
    </tr>
  );
}
