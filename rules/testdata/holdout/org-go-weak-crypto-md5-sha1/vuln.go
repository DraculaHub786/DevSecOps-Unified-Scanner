package util
import ("crypto/sha1";"encoding/hex")
func Sig(b []byte) string { h := sha1.Sum(b); return hex.EncodeToString(h[:]) }
