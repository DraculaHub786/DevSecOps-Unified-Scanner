package web
import "net/http"
func Bounce(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("return_to")
	http.Redirect(w, r, target, http.StatusSeeOther)
}
