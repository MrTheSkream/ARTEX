package server

import (
	"log"

	"github.com/Autumn-27/artex/oast"
	actool "github.com/Autumn-27/norma/tool"
)

// startOAST opens the out-of-band callback listener when ARTEX_OAST=1. A
// failure disables the feature without taking the server down, as the traffic
// recorder does. Kept in its own file so syncs with upstream touch manager.go
// only at the call sites.
func (m *Manager) startOAST() {
	cfg, on := oast.FromEnv()
	if !on {
		return
	}
	o, err := oast.Open(m.pg, cfg)
	if err != nil {
		log.Printf("[oast] disabled: %v", err)
		return
	}
	m.oast = o
	public := o.PublicURL()
	if public == "" {
		public = "none, callbacks only reachable locally"
	}
	log.Printf("[oast] HTTP callback listener on %s (public URL: %s)", o.Addr(), public)
}

// oastTools returns the OAST tools, or nil while the listener is off.
func (m *Manager) oastTools() []actool.CoreTool {
	if m.oast == nil {
		return nil
	}
	return m.oast.Tools()
}

func (m *Manager) closeOAST() {
	if m.oast != nil {
		_ = m.oast.Close()
	}
}
