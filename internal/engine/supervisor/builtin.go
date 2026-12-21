package supervisor

import (
	"fmt"

	"github.com/always-erfan/e2ray/internal/engine"
)

func newBuiltinProcess(spec engine.ProcessSpec, emitLine func(string, string, string), onExit func(string, int, string)) (process, error) {
	if spec.Builtin == nil {
		return nil, fmt.Errorf("builtin process has no configuration")
	}
	switch spec.Builtin.Kind {
	case "ssh":
		return newSSHProcess(spec, emitLine, onExit), nil
	default:
		return nil, fmt.Errorf("unknown built-in process %q", spec.Builtin.Kind)
	}
}
