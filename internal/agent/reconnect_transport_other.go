//go:build !linux

package agent

import (
	"errors"
	"net"
	"strconv"
	"time"
)

func listenRunTransport(_ *AgentRun) (net.Listener, string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return l, strconv.Itoa(l.Addr().(*net.TCPAddr).Port), nil
}

func dialRunTransport(_ *AgentRun, port string) (net.Conn, error) {
	if _, err := strconv.Atoi(port); err != nil {
		return nil, errors.New("unreadable link record")
	}
	return net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 10*time.Second)
}
