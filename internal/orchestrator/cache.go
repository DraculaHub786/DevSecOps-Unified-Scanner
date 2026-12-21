package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// FileCache provides a content-addressed SHA-256 disk cache for per-file scanner
// results (secret and SAST embedded scans). Raw secrets are never stored: callers
// must ensure Finding.Snippet and Finding.Message are already redacted before Put.
type FileCache struct {
	dir     string
	enabled bool
	mu      sync.Mutex
}

// NewFileCache opens a cache under <repoPath>/.sentinel/cache. Set SENTINEL_NO_CACHE=1
// to disable caching.
func NewFileCache(repoPath string) *FileCache {
	if os.Getenv("SENTINEL_NO_CACHE") != "" || repoPath == "" {
		return &FileCache{enabled: false}
	}
	return &FileCache{
		dir:     filepath.Join(repoPath, ".sentinel", "cache"),
		enabled: true,
	}
}

// CacheKey computes the SHA-256 cache key for a single file and scanner rule set.
func CacheKey(engineVersion, rulesHash, relPath string, content []byte) string {
	raw := slices.Concat([]byte(engineVersion+"\x00"+rulesHash+"\x00"+relPath+"\x00"), content)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Get retrieves cached findings for key, returning (findings, true) on hit.
func (c *FileCache) Get(key string) ([]Finding, bool) {
	if c == nil || !c.enabled || key == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := filepath.Join(c.dir, key[:2], key+".json")
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var findings []Finding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, false
	}
	return findings, true
}

// Put stores findings under key, creating parent directories as needed.
// Any entry belonging to CategorySecret with an unredacted-looking snippet is skipped
// as a defense-in-depth safeguard.
func (c *FileCache) Put(key string, findings []Finding) {
	if c == nil || !c.enabled || key == "" {
		return
	}
	safe := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.Category == CategorySecret && f.Snippet != "" && len(f.Snippet) > 20 && f.Snippet[:4] != "sha2" {
			// Skip writing potentially unredacted secret snippets to disk cache.
			return
		}
		safe = append(safe, f)
	}
	data, err := json.Marshal(safe)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := filepath.Join(c.dir, key[:2], key+".json")
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return
	}
	_ = os.WriteFile(p, data, 0644)
}
