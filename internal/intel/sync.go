package intel

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	maxFeed = 100 << 20
)

// Sync downloads both feeds. It is the only code here that uses the network and
// runs only when the user asks for it.
func Sync(ctx context.Context, dir, kevURL, epssURL string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	kev, err := fetch(ctx, kevURL)
	if err != nil {
		return err
	}
	var check struct {
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	if json.Unmarshal(kev, &check) != nil || len(check.Vulnerabilities) == 0 {
		return fmt.Errorf("KEV feed has no entries; keeping the old copy")
	}
	raw, err := fetch(ctx, epssURL)
	if err != nil {
		return err
	}
	scores, err := parseEPSS(strings.NewReader(string(raw)))
	if err != nil {
		return err
	}
	epss, err := json.Marshal(scores)
	if err != nil {
		return err
	}
	if err := replace(filepath.Join(dir, "kev.json"), kev); err != nil {
		return err
	}
	return replace(filepath.Join(dir, "epss.json"), epss)
}

func fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxFeed))
}

func parseEPSS(r io.Reader) (map[string]float64, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("EPSS feed is not gzip: %w", err)
	}
	out := map[string]float64{}
	sc := bufio.NewScanner(io.LimitReader(gz, maxFeed))
	for sc.Scan() {
		cols := strings.Split(sc.Text(), ",")
		if len(cols) < 2 || !strings.HasPrefix(cols[0], "CVE-") {
			continue
		}
		if v, err := strconv.ParseFloat(cols[1], 64); err == nil {
			out[cols[0]] = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("EPSS feed has no scores; keeping the old copy")
	}
	return out, nil
}

func replace(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
