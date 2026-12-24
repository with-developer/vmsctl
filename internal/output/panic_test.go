package output

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

type boomFacts struct {
	Present bool `json:"present"`
}

// boomCollector is a collector that panics with said.
type boomCollector struct{ said any }

func (boomCollector) Name() string          { return "boom" }
func (boomCollector) Version() int          { return 1 }
func (boomCollector) Access() engine.Access { return engine.AccessFilesystem }
func (boomCollector) Type() reflect.Type    { return reflect.TypeFor[boomFacts]() }
func (c boomCollector) Collect(context.Context, *hostfs.Host) (engine.Facts, error) {
	panic(c.said)
}

// What a collector's panic says can hold a value of the host: no output of the scan has it, and each says which collector it was.
func TestNoOutputHasWhatACollectorsPanicSaid(t *testing.T) {
	const secret = "s3cretOfTheHost"
	const want = "the boom collector panicked: this is a bug of vmsctl, please report it"
	content := &engine.Content{
		Checks: map[string]*engine.Check{
			"x.expect": {ID: "x.expect", Version: 1, Title: "T", Severity: engine.SeverityLow, Expect: "boom.present"},
			"x.manual": {ID: "x.manual", Version: 1, Title: "T", Severity: engine.SeverityLow,
				Manual: &engine.ManualSpec{Guidance: "look", GuidanceKo: "확인하세요", Show: "[string(boom.present)]"}},
		},
		Profiles: map[string]*engine.Profile{"p": {ID: "p", Revision: 1, Title: "P", Controls: []engine.Control{
			{ID: "C-01", Title: "C", Severity: engine.SeverityLow, Checks: []string{"x.expect"}},
			{ID: "C-02", Title: "C", Severity: engine.SeverityLow, Checks: []string{"x.manual"}},
		}}},
	}
	for kind, said := range map[string]any{"string": secret, "error": errors.New(secret), "value": struct{ Hash string }{secret}} {
		t.Run(kind, func(t *testing.T) {
			e, err := engine.New(content, boomCollector{said})
			if err != nil {
				t.Fatal(err)
			}
			host := hostfs.NewTestHost(hostfs.NewMemFS(), nil, false)
			res, err := e.Scan(context.Background(), host, engine.Options{Profile: "p"})
			if err != nil {
				t.Fatal(err)
			}
			doc, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(doc, []byte(secret)) || !bytes.Contains(doc, []byte(`"error":"`+want+` (at output.boomCollector.Collect panic_test.go:`)) {
				t.Errorf("the result document: %s\nwant %q in it and nothing the panic said", doc, want)
			}
			for _, c := range res.Checks {
				if !strings.Contains(c.Reason, want) {
					t.Errorf("%s: reason %q, want %q in it", c.ID, c.Reason, want)
				}
			}
			for _, format := range Formats {
				for _, lang := range []string{"en", "ko"} {
					var b bytes.Buffer
					if err := Write(&b, res, format, Options{Lang: lang, Verbose: true}); err != nil {
						t.Fatal(err)
					}
					if strings.Contains(b.String(), secret) {
						t.Errorf("%s (%s) has what the panic said:\n%s", format, lang, b.String())
					}
					if format == "table" && !strings.Contains(strings.Join(strings.Fields(b.String()), " "), "boom collector panicked") {
						t.Errorf("table (%s) does not say that the collector panicked:\n%s", lang, b.String())
					}
				}
			}
		})
	}
}
