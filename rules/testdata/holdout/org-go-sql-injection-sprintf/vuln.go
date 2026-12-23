package api
import ("database/sql";"fmt";"github.com/gin-gonic/gin")
func Get(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		row := db.QueryRow(fmt.Sprintf("SELECT balance FROM accounts WHERE owner = '%s'", c.Query("owner")))
		_ = row
	}
}
