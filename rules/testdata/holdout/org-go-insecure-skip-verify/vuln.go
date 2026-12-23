package net2
import "crypto/tls"
var Cfg = tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
