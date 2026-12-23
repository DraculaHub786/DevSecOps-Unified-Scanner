package main
import "net"
func listen() (net.Listener, error) { return net.Listen("tcp", ":9090") }
