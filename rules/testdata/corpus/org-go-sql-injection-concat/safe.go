package store
import ("database/sql";"net/http")
func Orders(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	id := r.FormValue("customer")
	return db.Query("SELECT * FROM orders WHERE customer_id = $1", id)
}
