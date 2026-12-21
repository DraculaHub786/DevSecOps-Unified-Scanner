package orchestrator

import (
	"context"
	"runtime"
	"slices"
	"sync"
)

// SkippedFile records a file that was not scanned during discovery and why.
type SkippedFile struct {
	Path   string `json:"path"`
	Reason string `json:"reason"` // "too-large" | "binary" | "unreadable"
}

// ScanFiles executes scan across files concurrently using a bounded worker pool
// sized to runtime.NumCPU(), returning combined findings in deterministic input order.
func ScanFiles(ctx context.Context, files []string, scan func(string) ([]Finding, error)) ([]Finding, error) {
	if len(files) == 0 {
		return nil, nil
	}
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	if workers > len(files) {
		workers = len(files)
	}

	results := make([][]Finding, len(files))
	errs := make([]error, len(files))

	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, f := range files {
		if ctx.Err() != nil {
			errs[i] = ctx.Err()
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, file string) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := ctx.Err(); err != nil {
				errs[idx] = err
				return
			}
			r, err := scan(file)
			results[idx] = r
			errs[idx] = err
		}(i, f)
	}
	wg.Wait()

	var firstErr error
	for _, e := range errs {
		if e != nil {
			firstErr = e
			break
		}
	}
	return slices.Concat(results...), firstErr
}
