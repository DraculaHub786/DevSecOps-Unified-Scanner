package api
import ("database/sql";"github.com/gin-gonic/gin")
func Get(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		row := db.QueryRow("SELECT balance FROM accounts WHERE owner = $1", c.Query("owner"))
		_ = row
	}
}
