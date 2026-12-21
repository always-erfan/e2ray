package services

import (
	"github.com/always-erfan/e2ray/internal/model"
)

// ConnectionService exposes connection control to the UI.
type ConnectionService struct {
	core *Core
}

// NewConnectionService creates the service.
func NewConnectionService(core *Core) *ConnectionService { return &ConnectionService{core: core} }

// Status returns the current connection status.
func (s *ConnectionService) Status() model.ConnectionStatus { return s.core.Manager.Status() }

// Connect starts the given profile.
func (s *ConnectionService) Connect(profileID string) error { return s.core.Manager.Connect(profileID) }

// Disconnect stops the active connection.
func (s *ConnectionService) Disconnect() error { return s.core.Manager.Disconnect() }

// SubmitAuth answers an authentication challenge.
func (s *ConnectionService) SubmitAuth(input model.AuthInput) error {
	return s.core.Manager.SubmitAuth(input)
}

// CancelAuth dismisses an authentication challenge.
func (s *ConnectionService) CancelAuth(challengeID string) error {
	return s.core.Manager.CancelAuth(challengeID)
}

// RefreshIP probes the direct public IP while disconnected.
func (s *ConnectionService) RefreshIP() (string, error) {
	return s.core.Manager.RefreshDirectIP()
}

// History returns recent connection history.
func (s *ConnectionService) History(limit int) ([]*model.ConnectionRecord, error) {
	list, err := s.core.Store.ListHistory(limit)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*model.ConnectionRecord{}
	}
	return list, nil
}

// ClearHistory removes connection history.
func (s *ConnectionService) ClearHistory() error { return s.core.Store.ClearHistory() }
