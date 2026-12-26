package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// deleteProfile deletes the results of a profile of a host over the API, as an admin.
func (f *apiFixture) deleteProfile(t *testing.T, host, profile string) (int, DeletedResults, string) {
	t.Helper()
	admin, _ := f.credential(t, ScopeAdmin, "kim", "", 0)
	body, err := json.Marshal(map[string]string{"profile": profile})
	if err != nil {
		t.Fatal(err)
	}
	rec := f.send(http.MethodPost, fmt.Sprintf("/api/v1/hosts/%d/profiles/delete", hostRow(t, f.store, host)), string(body), admin, nil)
	var out struct {
		DeletedResults
		Error string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body, err)
	}
	return rec.Code, out.DeletedResults, out.Error
}

func (f *apiFixture) mustDeleteProfile(t *testing.T, host, profile string) DeletedResults {
	t.Helper()
	code, d, refusal := f.deleteProfile(t, host, profile)
	if code != http.StatusOK {
		t.Fatalf("delete %s of %s: %d %s", profile, host, code, refusal)
	}
	return d
}

func (f *apiFixture) verified(t *testing.T) {
	t.Helper()
	if rep, err := f.store.VerifySignatures(t.Context()); err != nil || !rep.OK() {
		t.Errorf("verify: %+v %v", rep, err)
	}
	if rep := verifyWaivers(t, f.store); !rep.OK() {
		t.Errorf("verify the waivers: %+v", rep)
	}
}

// #762: a host that was scanned with two profiles, together and apart, is scanned with one of them only.
func TestDeleteTheResultsOfAProfile(t *testing.T) {
	f := emptyFixture(t)
	both := profileStatuses{kisa: {"U-01": "FAIL", "U-02": "PASS"}, essentials: {"ES-01": "FAIL", "ES-22": "FAIL"}}
	mixed := f.scanned(t, "web-01", "both", both)
	alone := f.scanned(t, "web-01", "alone", profileStatuses{essentials: {"ES-01": "FAIL", "ES-22": "FAIL"}})
	other := f.scanned(t, "web-02", "other", both)
	f.waiveOf(t, "web-01", essentials, "ES-22")
	f.waiveOf(t, "web-01", kisa, "U-01")
	f.waiveOf(t, "web-02", essentials, "ES-22")
	latest := f.scanned(t, "web-01", "latest", profileStatuses{kisa: {"U-01": "FAIL", "U-02": "PASS"}})
	_, doc := f.get(t, f.api, fmt.Sprintf("/api/v1/scans/%d", mixed))
	var before HostDetail
	f.json(t, fmt.Sprintf("/api/v1/hosts/1?profile=%s", kisa), &before)
	var old HostDetail
	f.json(t, "/api/v1/hosts/1?profile=essentials", &old)
	if !slices.Equal(before.Profiles, []string{essentials, kisa}) || old.LatestScan != alone || old.NewestScan != latest {
		t.Fatalf("the host: %+v", before)
	}

	if d := f.mustDeleteProfile(t, "web-01", essentials); d != (DeletedResults{Host: 1, Profile: essentials, Scans: 1, Kept: 1, Waivers: 1}) {
		t.Errorf("deleted: %+v", d)
	}
	f.verified(t)

	// What the host reported of the other profile is as it was, with its history and its waiver.
	var after HostDetail
	f.json(t, fmt.Sprintf("/api/v1/hosts/1?profile=%s", kisa), &after)
	if !slices.Equal(after.Profiles, []string{kisa}) || len(after.Results) != 1 || after.LatestScan != latest || after.NewestScan != latest || after.Counts["WAIVED"] != 1 {
		t.Errorf("the host: %+v", after)
	}
	if !reflect.DeepEqual(after.Controls, before.Controls) || !reflect.DeepEqual(after.Scans, before.Scans) {
		t.Errorf("the other profile changed:\nbefore %+v %+v\nafter  %+v %+v", before.Controls, before.Scans, after.Controls, after.Scans)
	}
	// The document is what the host sent; the scan with the profile alone is gone.
	if _, got := f.get(t, f.api, fmt.Sprintf("/api/v1/scans/%d", mixed)); string(got) != string(doc) {
		t.Error("the document of the scan with both profiles changed")
	}
	if code, _ := f.get(t, f.api, fmt.Sprintf("/api/v1/scans/%d", alone)); code != http.StatusNotFound {
		t.Errorf("the scan with the profile alone: %d", code)
	}
	// The profile counts for the other host only, everywhere.
	var o Overview
	f.json(t, "/api/v1/overview?profile=essentials", &o)
	if o.Hosts != 1 || o.HostsOther != 1 || o.Counts["FAIL"] != 1 || o.Counts["WAIVED"] != 1 {
		t.Errorf("the overview: %+v", o)
	}
	if v := f.currentVerdicts(t, essentials); len(v) != 2 || v["web-02 ES-01"] != "FAIL" || v["web-02 ES-22"] != "WAIVED" {
		t.Errorf("the verdicts: %v", v)
	}
	var trend struct{ Points []TrendPoint }
	f.json(t, "/api/v1/trend?days=1&profile=essentials", &trend)
	if p := trend.Points[0]; p.Hosts != 1 || p.Counts["FAIL"] != 1 {
		t.Errorf("the trend: %+v", p)
	}
	list, err := f.store.Waivers(t.Context(), WaiverFilter{States: []string{WaiverRevoked}})
	if err != nil || len(list.Waivers) != 1 || list.Waivers[0].Control != "ES-22" || list.Waivers[0].Asset.Name != "web-01" || list.Waivers[0].RevokeReason != "the results of the profile were deleted" {
		t.Errorf("the revoked waivers: %+v %v", list, err)
	}
	var detail string
	var who int64
	if err := f.store.db.QueryRow(`SELECT detail, credential_id FROM audit WHERE action = 'profile-deleted'`).Scan(&detail, &who); err != nil {
		t.Fatal(err)
	}
	if want := `host 1 profile "essentials" until 2026-11-02T12:00:00Z deleted by kim: 1 scans of web-01, and 1 more kept for their other profiles`; detail != want || who == 0 {
		t.Errorf("the audit row: %d %q, want %q", who, detail, want)
	}

	// Retention goes on as for a host that never had the profile.
	f.clock = f.clock.Add(100 * 24 * time.Hour)
	if n, err := f.store.Prune(t.Context(), 24*time.Hour); err != nil || n != 1 {
		t.Errorf("pruned %d %v, want the scan with both profiles", n, err)
	}
	if n := count(t, f.store, fmt.Sprintf(`SELECT count(*) FROM scans WHERE id IN (%d, %d)`, latest, other)); n != 2 {
		t.Errorf("%d of the two latest scans are left", n)
	}
	f.verified(t)
}

func TestDeleteTheResultsOfAProfileRefusals(t *testing.T) {
	f := emptyFixture(t)
	f.scanned(t, "web-01", "e", profileStatuses{essentials: {"ES-01": "FAIL"}})
	f.scanned(t, "web-01", "k", profileStatuses{kisa: {"U-01": "FAIL"}})
	f.scanned(t, "web-02", "x", profileStatuses{"isms-p": {"2.1": "FAIL"}})
	admin, _ := f.credential(t, ScopeAdmin, "kim", "", 0)
	before := dump(t, f.store)
	for _, tc := range []struct {
		name, path, body string
		want             int
		says             string
	}{
		{"the profile of the latest scan", "1", `{"profile":"kisa-2026"}`, http.StatusConflict, "latest scan was made with this profile"},
		{"a profile of another host", "1", `{"profile":"isms-p"}`, http.StatusNotFound, "no result of this profile"},
		{"no such profile", "1", `{"profile":"nothing"}`, http.StatusNotFound, "no result of this profile"},
		{"no such host", "9", `{"profile":"essentials"}`, http.StatusNotFound, "no such host"},
		{"not a host", "x", `{"profile":"essentials"}`, http.StatusBadRequest, ""},
		{"no profile", "1", `{}`, http.StatusBadRequest, ""},
		{"an empty profile", "1", `{"profile":""}`, http.StatusBadRequest, ""},
		{"every profile", "1", `{"profile":"all"}`, http.StatusNotFound, ""},
		{"a field that is not known", "1", `{"profile":"essentials","force":true}`, http.StatusBadRequest, ""},
		{"two values", "1", `{"profile":"essentials"}{"profile":"kisa-2026"}`, http.StatusBadRequest, ""},
		{"a long one", "1", `{"profile":"` + strings.Repeat("a", 2000) + `"}`, http.StatusRequestEntityTooLarge, ""},
		{"no body", "1", ``, http.StatusBadRequest, ""},
	} {
		rec := f.send(http.MethodPost, "/api/v1/hosts/"+tc.path+"/profiles/delete", tc.body, admin, nil)
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.says) {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
	after := dump(t, f.store)
	delete(before, "rows credentials") // when it was last used
	delete(after, "rows credentials")
	if !reflect.DeepEqual(after, before) {
		t.Error("a refusal changed the database")
	}
}

// What was deleted is not accepted again, whether the host signs or not, and what is scanned after it is.
func TestADeletedResultDoesNotComeBack(t *testing.T) {
	const deleted = "were deleted"
	for _, unsigned := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsigned %v", unsigned), func(t *testing.T) {
			f := emptyFixture(t)
			s := newSigner(t, f)
			s.unsigned = unsigned
			step := func(what string, doc []byte, want int, says string) {
				t.Helper()
				f.clock = f.clock.Add(time.Minute)
				if code := s.send(t, doc); code != want || !strings.Contains(s.lastRefusal, says) {
					t.Errorf("%s: %d %q, want %d %q", what, code, s.lastRefusal, want, says)
				}
			}
			one := func(profile string) profileStatuses { return profileStatuses{profile: {"C-1": "FAIL"}} }
			both := s.doc(t, "both", 10, profileStatuses{kisa: {"C-1": "PASS"}, essentials: {"C-1": "PASS"}})
			first, last := s.doc(t, "first", 20, one(essentials)), s.doc(t, "last", 30, one(essentials))
			f.clock = f.clock.Add(time.Hour)
			step("both", both, http.StatusCreated, "")
			step("first", first, http.StatusCreated, "")
			step("last", last, http.StatusCreated, "")
			step("kisa", s.doc(t, "k", 40, one(kisa)), http.StatusCreated, "")
			f.mustDeleteProfile(t, "web-01", essentials)

			step("the first one again", first, http.StatusConflict, deleted)
			step("the last one again", last, http.StatusConflict, deleted)
			step("the kept one again", both, http.StatusOK, "") // it is stored: a retry
			step("one never sent, from before", s.doc(t, "late", 25, one(essentials)), http.StatusConflict, deleted)
			f.clock = f.clock.Add(48 * time.Hour)
			if n, err := f.store.Prune(t.Context(), time.Hour); err != nil || n != 1 {
				t.Fatalf("pruned %d %v", n, err)
			}
			step("the kept one after it was pruned", both, http.StatusConflict, "")
			f.verified(t)

			// The profile is used again, and deleted again.
			step("a new one", s.doc(t, "new", 31, one(essentials)), http.StatusCreated, "")
			step("kisa again", s.doc(t, "k2", 50, one(kisa)), http.StatusCreated, "")
			f.verified(t)
			f.mustDeleteProfile(t, "web-01", essentials)
			for i, doc := range [][]byte{first, last, s.doc(t, "new", 31, one(essentials))} {
				step(fmt.Sprintf("after the second deletion, %d", i), doc, http.StatusConflict, deleted)
			}
			f.verified(t)

			// The other profile, another host, and a host of the same name after the whole host was deleted, are not concerned.
			step("kisa", s.doc(t, "k3", 60, one(kisa)), http.StatusCreated, "")
			s.host = "web-02"
			if doc := s.doc(t, "other", 5, one(essentials)); unsigned {
				step("another host", []byte(strings.Replace(string(doc), "019a43c2-6f0e-7b51-9b5f-3c2e8d1a4f10", "another-id", 1)), http.StatusCreated, "")
			}
			s.host = "web-01"
			deleteHost(t, f.store, hostRow(t, f.store, "web-01"))
			step("the host as a new one", first, http.StatusCreated, "")
			f.verified(t)
		})
	}
}

// The deletion says which rows of a kept document are not there: verify finds any other difference.
func TestVerifyFindsChangesAroundADeletedProfile(t *testing.T) {
	const put = `INSERT INTO scan_controls (scan_row, profile, control_id, title, severity, status) SELECT id, 'essentials', 'ES-01', 'Title of ES-01', 'high', 'PASS' FROM scans WHERE scan_id = 'both'`
	for _, tc := range []struct {
		name, edit string
		ok         bool
	}{
		{"nothing", `SELECT 1`, true},
		{"a control of the deleted profile put back", put, false},
		{"the profile without its controls", `INSERT INTO profile_scans (host_row, profile, received_at, scan_row) SELECT host_row, 'essentials', received_at, id FROM scans WHERE scan_id = 'both'`, false},
		{"a control of the other profile gone", `DELETE FROM scan_controls WHERE profile = 'kisa-2026' AND scan_row = 1`, false},
		{"a control of the scan after the deletion gone", `DELETE FROM scan_controls WHERE profile = 'essentials'`, false},
		{"the deletion gone", `DELETE FROM audit WHERE action = 'profile-deleted'`, false},
		{"the deletion of another profile", `UPDATE audit SET detail = replace(detail, 'essentials', 'essentialz') WHERE action = 'profile-deleted'`, false},
		{"the deletion not readable", `UPDATE audit SET detail = 'host 1 profile essentials' WHERE action = 'profile-deleted'`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := emptyFixture(t)
			f.scanned(t, "web-01", "both", profileStatuses{kisa: {"U-01": "FAIL"}, essentials: {"ES-01": "FAIL"}})
			f.scanned(t, "web-01", "k", profileStatuses{kisa: {"U-01": "FAIL"}})
			f.mustDeleteProfile(t, "web-01", essentials)
			doc := strings.Replace(string(scanDoc(t, "web-01", "again", profileStatuses{essentials: {"ES-01": "FAIL"}})), `"startedAt":"2026-11-02T12:00:00Z"`, `"startedAt":"2026-11-02T13:00:00Z"`, 1)
			f.clock = f.clock.Add(time.Hour)
			if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), []byte(doc)); code != http.StatusCreated {
				t.Fatalf("%d %v", code, out)
			}
			if _, err := f.store.db.Exec(tc.edit); err != nil {
				t.Fatal(err)
			}
			rep, err := f.store.VerifySignatures(t.Context())
			if err != nil || rep.OK() != tc.ok {
				t.Errorf("%+v %v", rep, err)
			}
		})
	}
}

// The host's latest scan is never one whose results were deleted: a deletion does not account for a change of it, such as the scan of another
// host that was given the number of the one with the deletion.
func TestVerifyDoesNotExcuseTheLatestScan(t *testing.T) {
	f := emptyFixture(t)
	f.scanned(t, "web-02", "other", profileStatuses{kisa: {"U-01": "PASS"}, essentials: {"ES-01": "FAIL"}}) // host 1, the one that is changed
	f.scanned(t, "web-01", "both", profileStatuses{kisa: {"U-01": "FAIL"}, essentials: {"ES-01": "FAIL"}})
	f.scanned(t, "web-01", "k", profileStatuses{kisa: {"U-01": "FAIL"}})
	f.mustDeleteProfile(t, "web-01", essentials)
	f.verified(t)
	if _, err := f.store.db.Exec(`PRAGMA foreign_keys = OFF; DELETE FROM scans WHERE host_row = 2; DELETE FROM profile_scans WHERE host_row = 2; DELETE FROM hosts WHERE id = 2;
		UPDATE hosts SET id = 2 WHERE id = 1; UPDATE scans SET host_row = 2; UPDATE profile_scans SET host_row = 2;
		DELETE FROM scan_controls WHERE profile = 'essentials'; DELETE FROM scan_profiles WHERE profile = 'essentials'; DELETE FROM profile_scans WHERE profile = 'essentials'`); err != nil {
		t.Fatal(err)
	}
	if rep, err := f.store.VerifySignatures(t.Context()); err != nil || !slices.Equal(rep.Derived, []int64{1}) {
		t.Errorf("%+v %v", rep, err)
	}
}

// Names that could be taken for something else in the audit row, and the longest ones: the deletion is read as it was written.
func TestDeletedProfilesWithOddNames(t *testing.T) {
	names := []string{`a" until 2020-01-01T00:00:00Z `, `host 2 profile "x"`, "with space", `back\slash`, "`", "한글", "%q", "\u2028", strings.Repeat("\u2028", 21), strings.Repeat(`"`, 64), "none"}
	host := strings.Repeat("h", 253)
	f := emptyFixture(t)
	of := profileStatuses{}
	for _, name := range names {
		of[name] = map[string]string{"C-1": "FAIL"}
	}
	f.scanned(t, "web-02", "x", of) // host 1: what happens to host 2 is not its business
	f.scanned(t, host, "a", of)
	f.scanned(t, host, "k", profileStatuses{kisa: {"U-01": "FAIL"}})
	for i, name := range names {
		d := f.mustDeleteProfile(t, host, name)
		if want := i == len(names)-1; (d.Scans == 1) != want { // it is kept as long as it has another profile; the document's scan goes with the last
			t.Errorf("%q: %+v", name, d)
		}
		got, err := profileDeletions(t.Context(), f.store.db, d.Host)
		if err != nil || len(got) != i+1 || got[name].until.Format(time.RFC3339) != "2026-11-02T12:00:00Z" {
			t.Fatalf("%q: %+v %v", name, got, err)
		}
		f.verified(t)
	}
	if got, err := profileDeletions(t.Context(), f.store.db, hostRow(t, f.store, "web-02")); err != nil || len(got) != 0 {
		t.Errorf("the other host: %+v %v", got, err)
	}
	for _, name := range names {
		doc := scanDoc(t, host, "again", profileStatuses{name: {"C-1": "FAIL"}})
		if code, out := post(t, f.srv, token(t, f.store, ScopeIngest, ""), doc); code != http.StatusConflict {
			t.Errorf("%q again: %d %v", name, code, out)
		}
	}
}

// A result of which the facts were not read yet, as an earlier release stored it, gets none of a profile that was deleted.
func TestFactsOfADeletedProfileAreNotWritten(t *testing.T) {
	f := emptyFixture(t)
	mixed := f.scanned(t, "web-01", "both", profileStatuses{kisa: {"U-01": "FAIL"}, essentials: {"ES-01": "FAIL"}})
	f.scanned(t, "web-01", "k", profileStatuses{kisa: {"U-01": "FAIL"}})
	if _, err := f.store.db.Exec(`DELETE FROM scan_profiles; INSERT INTO scan_facts_todo (scan_row) SELECT id FROM scans`); err != nil {
		t.Fatal(err)
	}
	f.mustDeleteProfile(t, "web-01", essentials)
	f.verified(t)
	if err := f.store.migrateTo(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.store.fillFacts(t.Context(), func(int) {}, func(n int, at string) { t.Errorf("%d panics: %s", n, at) }); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.store, `SELECT count(*) FROM scan_facts_todo`); n != 0 {
		t.Errorf("%d results are not read", n)
	}
	if n := count(t, f.store, fmt.Sprintf(`SELECT count(*) FROM scan_profiles WHERE scan_row = %d`, mixed)); n != 1 {
		t.Errorf("the scan has %d profiles, want one", n)
	}
	f.verified(t)
}

// lastVersionWithoutDeletedProfiles is the schema of 1.7.0.
const lastVersionWithoutDeletedProfiles = 15

// A database of 1.7.0: only the index is new, nothing is written into the tables, and deleting works on what it had.
func TestDeletedProfilesUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	old, err := openStore(path, true, lastVersionWithoutDeletedProfiles)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := fillOldStore(t, old)
	for i, of := range []profileStatuses{{kisa: {"U-01": "FAIL"}, essentials: {"ES-01": "FAIL"}}, {essentials: {"ES-01": "PASS"}}, {kisa: {"U-01": "PASS"}}} {
		f.scanned(t, "two-01", fmt.Sprintf("two-%d", i), of)
	}
	before := dump(t, old)
	_ = old.Close()
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	after := dump(t, store)
	if after["schema index audit_profile_deleted"] == "" {
		t.Error("no index")
	}
	delete(after, "schema index audit_profile_deleted")
	if !reflect.DeepEqual(after, before) {
		t.Error("the upgrade changed more than the index")
	}
	f.store, f.srv = store, New(Config{Store: store, Rate: 100000, Now: func() time.Time { return f.clock }})
	f.verified(t)
	if d := f.mustDeleteProfile(t, "two-01", essentials); d.Scans != 1 || d.Kept != 1 {
		t.Errorf("deleted %+v", d)
	}
	f.verified(t)
}

func TestIngestLooksUpDeletionsByTheIndex(t *testing.T) {
	f := emptyFixture(t)
	var id, parent, unused int
	var plan string
	if err := f.store.db.QueryRow(`EXPLAIN QUERY PLAN SELECT seq, detail FROM audit WHERE action = '`+auditProfileDeleted+`' AND detail >= ? AND detail < ?`, "a", "b").Scan(&id, &parent, &unused, &plan); err != nil || !strings.Contains(plan, "audit_profile_deleted") {
		t.Errorf("%q %v", plan, err)
	}
}

// deleteSome deletes the results of a profile that the latest scan of the host does not have, if there is one.
func deleteSome(t *testing.T, f *apiFixture, rnd *rand.Rand, profiles []string) string {
	t.Helper()
	profile := profiles[rnd.IntN(len(profiles))]
	switch _, err := f.store.DeleteProfileResults(t.Context(), ActorCLI, "cli", 1, profile); {
	case err == nil:
		return profile
	case errors.Is(err, ErrNoResults), errors.Is(err, ErrProfileInUse), errors.Is(err, ErrNotFound):
		return ""
	default:
		t.Fatal(err)
		return ""
	}
}
