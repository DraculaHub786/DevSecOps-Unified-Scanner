package auth
import ("crypto/md5";"encoding/hex")
func HashPassword(p string) string {
	sum := md5.Sum([]byte(p))
	return hex.EncodeToString(sum[:])
}
