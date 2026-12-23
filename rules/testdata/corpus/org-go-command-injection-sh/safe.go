package ops
import ("net/http";"os/exec")
func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("ping", "-c", "1", host).Output()
	w.Write(out)
}
