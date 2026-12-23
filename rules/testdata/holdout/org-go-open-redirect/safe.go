package web
import ("net/http";"strings")
func Bounce(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("return_to")
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") { target = "/" }
	http.Redirect(w, r, target, http.StatusSeeOther)
}
