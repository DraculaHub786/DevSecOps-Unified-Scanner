package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSync(t *testing.T) {
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write([]byte("#model:test\ncve,epss,percentile\nCVE-2099-0001,0.5,0.9\n"))
	z.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}`))
			return
		}
		w.Write(gz.Bytes())
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := Sync(context.Background(), dir, srv.URL+"/kev", srv.URL+"/epss"); err != nil {
		t.Fatal(err)
	}
	f := &Feed{kev: map[string]bool{}, epss: map[string]float64{}}
	f.merge(dir)
	if kev, epss := f.Lookup("CVE-2099-0001"); !kev || epss != 0.5 {
		t.Fatal(kev, epss)
	}
}
