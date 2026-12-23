package token
import ("fmt";"math/rand")
func ResetToken() string {
	return fmt.Sprintf("%d", rand.Int63())
}
