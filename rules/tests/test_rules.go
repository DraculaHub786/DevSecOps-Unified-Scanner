//go:build ignore

package tests

import (
	"crypto/des"
	"crypto/md5"
	"database/sql"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func bad(db *sql.DB, input string, r *http.Request) {
	// ruleid: org-hardcoded-aws-credentials
	_ = "AKIA1234567890ABCDEF"

	// ruleid: org-hardcoded-github-token
	_ = "ghp_1234567890abcdef1234567890abcdef1234"

	// ruleid: org-hardcoded-jwt-secret
	jwt.Sign(input, "super-secret-key")

	// ruleid: org-hardcoded-slack-webhook
	_ = "https://hooks.slack.com/services/T123/B456/7890abcdef"

	// ruleid: org-go-sql-injection-sprintf, org-go-sql-injection-concat
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", input))

	// ruleid: org-go-sql-injection-concat
	db.Query("SELECT * FROM users WHERE id = " + input)

	// ruleid: org-go-command-injection-sh
	exec.Command("sh", "-c", input)

	// ruleid: org-go-insecure-skip-verify
	_ = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	// ruleid: org-go-weak-crypto-md5-sha1
	_ = md5.New()

	// ruleid: org-go-weak-des-cipher
	_, _ = des.NewCipher([]byte("12345678"))

	// ruleid: org-go-insecure-random-number
	_ = rand.Int()

	// ruleid: org-go-path-traversal-open
	_, _ = os.Open(filepath.Join("/tmp", r.URL.Query().Get("file")))

	// ruleid: org-go-bind-all-interfaces
	_, _ = net.Listen("tcp", ":8080")

	// ruleid: org-http-server-timeouts, org-go-bind-all-interfaces
	_ = http.ListenAndServe(":8080", nil)

	// ruleid: org-bounded-request-body
	_, _ = io.ReadAll(r.Body)

	// ruleid: org-go-cookie-missing-httponly-secure
	_ = &http.Cookie{Name: "session", Value: "123", HttpOnly: false}

	// ruleid: org-go-open-redirect
	http.Redirect(nil, r, r.URL.Query().Get("url"), http.StatusFound)
}

func ok(db *sql.DB, input string) {
	// ok: org-go-sql-injection-sprintf
	db.Query("SELECT * FROM users WHERE id = ?", input)

	// ok: org-go-sql-injection-concat
	db.Exec("SELECT * FROM users WHERE id = ?", input)

	// ok: org-go-command-injection-sh
	exec.Command("ls", "-la")
}

// Per-route rate limiting
func routeLimitSetup(r *Engine, mux *http.ServeMux, h http.HandlerFunc, limiter func(http.Handler) http.Handler) {
	// ruleid: org-go-route-missing-rate-limit
	r.POST("/login", h)
	// ok: org-go-route-missing-rate-limit
	r.POST("/login2", rateLimit(), h)
	// ruleid: org-go-http-handler-missing-rate-limit
	mux.HandleFunc("POST /pay", h)
	// ok: org-go-http-handler-missing-rate-limit
	mux.Handle("POST /pay2", limiter(h))
}

func routeLimitGrouped(g *Engine, h http.HandlerFunc) {
	g.Use(rateLimit())
	// ok: org-go-route-missing-rate-limit
	g.DELETE("/x", h)
}

func safeFileReads(r *http.Request, configPath string) {
	// ok: org-go-path-traversal-open
	_, _ = os.ReadFile(configPath)
	// ok: org-go-path-traversal-open
	_, _ = os.Open(filepath.Join("/tmp", "ground_truth.json"))
	// ok: org-go-path-traversal-open
	_, _ = os.Open(filepath.Join("/tmp", filepath.Base(r.URL.Query().Get("file"))))
}

func credentials() {
	// ruleid: org-hardcoded-credential-camelcase
	dbPassword := "Sup3rS3cretValue99!"
	_ = dbPassword
}

func notCredentials() {
	// ok: org-hardcoded-credential-camelcase
	tools := map[string]string{CategorySecret: "gitleaks"}
	// ok: org-hardcoded-credential-camelcase
	_ = "password: changeme-please"
	_ = tools
}
