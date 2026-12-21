package services

import (
	"github.com/always-erfan/e2ray/internal/model"
)

// EngineService reports discovered engine binaries and verification state.
type EngineService struct {
	core *Core
}

// NewEngineService creates the service.
func NewEngineService(core *Core) *EngineService { return &EngineService{core: core} }

// List returns all engines with availability, version and verification state.
func (s *EngineService) List() []model.EngineInfo { return s.core.Resolver.List() }
