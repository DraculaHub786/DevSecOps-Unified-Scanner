package files
import ("net/http";"os";"path/filepath")
func Download(w http.ResponseWriter, r *http.Request) {
	f, err := os.Open(filepath.Join("/srv/uploads", filepath.Base(r.URL.Query().Get("name"))))
	if err != nil { http.NotFound(w, r); return }
	defer f.Close()
}
