import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useAsync, useDebounced, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { hostsAddress, labelChoices, parseHostsView } from "../lib/format";
import type { HostFilter, HostSort, HostsView } from "../lib/format";
import { useListAddress } from "../lib/listAddress";
import { AgentTag, Await, ExportLink, HostMeta, NoHosts, NoMatch, NoResults, PageHeader, ResultCells, ResultHeads, RowsSkeleton, SearchBox, SelectField, SignedBadge } from "../components/ui";
import { imagesOnly, useProfile } from "../lib/profile";
import type { HostSummary } from "../lib/types";
import { STALE_DAYS } from "./Overview";

const PAGE = 50;
const NO_FILTERS = { q: "", filter: "", label: "" } as const;

export function HostsPage() {
  const { t } = useI18n();
  const now = useNow();
  // The filters are in the address (#/hosts?status=failing&label=env%3Dprod).
  const [view, setView] = useState<HostsView>(() => parseHostsView(location.hash));
  const change = (some: Partial<HostsView>) => setView((v) => ({ ...v, ...some }));
  useListAddress("hosts", view, setView, parseHostsView, hostsAddress);
  const { filter, sort, label } = view;
  const query = useDebounced(view.q, 250);
  const [pages, setPages] = useState(1);
  useEffect(() => setPages(1), [query, filter, sort, label]);
  const { list, selected } = useProfile();
  const params = { q: query, status: filter, sort, label, staleDays: STALE_DAYS };
  // Everything shown so far is asked for again: the server sorts the whole fleet, not a page of it.
  const state = useAsync(async () => {
    const list = await api.firstHosts(params, PAGE * pages);
    return { ...list, filtered: Boolean(query || filter || label) }; // while the next answer loads, this one is shown: what it says is about its own filters
  }, [query, filter, sort, label, pages]);
  const labels = useAsync(() => api.labels(), []);

  const filters: [HostFilter, string][] = [
    ["", t("filter.all")],
    ["failing", t("hosts.failing")],
    ["stale", t("hosts.stale")],
  ];
  const sorts: [HostSort, string][] = [
    ["name", t("hosts.sortName")],
    ["score", t("hosts.sortScore")],
    ["last", t("hosts.sortLast")],
  ];
  const choices = labelChoices(labels.data?.labels ?? [], label);

  return (
    <>
      <PageHeader title={t("hosts.title")} subtitle={t("hosts.subtitle")} find={false} />
      <section className="card flush" aria-label={t("hosts.title")}>
        <div className="toolbar">
          <SearchBox label={t("hosts.search")} value={view.q} onChange={(q) => change({ q })} />
          <div className="segmented" role="group" aria-label={t("filter.show")}>
            {filters.map(([value, text]) => (
              <button key={value} aria-pressed={filter === value} onClick={() => change({ filter: value })}>
                {text}
              </button>
            ))}
          </div>
          {/* there while the labels load too: the tools after it stay where they are */}
          {(labels.loading || choices.length > 0) && <SelectField label={t("hosts.label")} value={label} options={[["", t("filter.all")], ...choices.map((l): [string, string] => [l, l])]} onChange={(v) => change({ label: v })} />}
          <SelectField label={t("hosts.sortBy")} value={sort} options={sorts} onChange={(v) => change({ sort: v as HostSort })} />
          {/* the export has the hosts these filters list: none, only its header row (the shown answer can be of the filters before) */}
          {!DEMO && <ExportLink href={api.hostsCSV(params)} empty={!state.loading && state.data?.total === 0} />}
        </div>
        <Await state={state} skeleton={<RowsSkeleton />}>
          {(d) => {
            // no host listed has a result of the profile (they scanned with another one), as the profile list says
            const images = imagesOnly(list, selected) && d.hosts.every((h) => h.otherProfile);
            // no host at all, rather than none that matches: nothing has reported yet, or only images have
            if (d.total === 0 && !d.filtered) return images ? <NoHosts /> : <NoResults />;
            if (d.hosts.length === 0) return <NoMatch text={t("hosts.none")} onClear={() => change(NO_FILTERS)} />;
            return (
              <>
                {images && (
                  <p className="card-note">
                    {t("profile.imagesOnly")} <a href="#/images">{t("profile.toImages")}</a>
                  </p>
                )}
                <div className="table-wrap">
                  <table className="hosts">
                    <thead>
                      <tr>
                        <th scope="col">{t("hosts.name")}</th>
                        <th scope="col">{t("hosts.about")}</th>
                        <ResultHeads />
                      </tr>
                    </thead>
                    <tbody>
                      {d.hosts.map((h) => (
                        <HostRow key={h.id} host={h} now={now} onLabel={(l) => change({ label: l })} />
                      ))}
                    </tbody>
                  </table>
                </div>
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
      <td className="name-cell">
        <a className="hostname" href={`#/hosts/${h.id}`} onClick={(e) => e.stopPropagation()}>
          {h.name}
        </a>
        {h.signed && <SignedBadge fingerprint={h.keyFingerprint} />}
        {h.agentOnline && <AgentTag text={t("hosts.agent")} help={t("hosts.agentHelp")} />}
      </td>
      <td className="about-cell">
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
      <ResultCells host={h} now={now} />
    </tr>
  );
}
