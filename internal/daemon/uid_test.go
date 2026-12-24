package daemon

import (
	"os"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
)

// These tests serve the socket themselves.
func init() { ipc.DaemonUID = uint32(os.Getuid()) }
