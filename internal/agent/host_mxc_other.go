//go:build !darwin

package agent

import (
	"context"
	"fmt"
	"io"
)

func (hostMXCProvider) ready() string { return "host-mxc requires macOS on Apple Silicon" }
func (p hostMXCProvider) run(context.Context, *AgentRun, string, io.Writer) error {
	return fmt.Errorf("%s", p.ready())
}
func (p hostMXCProvider) clean(context.Context, *AgentRun) error {
	return fmt.Errorf("%s", p.ready())
}
