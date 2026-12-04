package audit

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

// Logger writes and queries administrative security audit logs.
type Logger struct {
	store db.Store
}

// NewLogger creates an audit logger backed by db.Store.
func NewLogger(store db.Store) *Logger {
	return &Logger{store: store}
}

// Record persists an audit event; failures are ignored so audit issues never mask primary errors.
func (l *Logger) Record(ctx context.Context, actor *db.Admin, action, targetType, targetID, ip, ua string, details any) {
	if l == nil || l.store == nil {
		return
	}
	var actorID *uuid.UUID
	actorName := "system"
	if actor != nil {
		id := actor.ID
		actorID = &id
		actorName = actor.Username
	}
	raw := json.RawMessage(`{}`)
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = b
		}
	}
	_ = l.store.InsertAuditLog(ctx, &db.AuditLog{
		ActorAdminID:  actorID,
		ActorUsername: actorName,
		Action:        action,
		TargetType:    targetType,
		TargetID:      targetID,
		IPAddress:     ip,
		UserAgent:     ua,
		Details:       raw,
	})
}

// List returns recent audit entries, scoped to actorAdminID when non-nil.
func (l *Logger) List(ctx context.Context, actorAdminID *uuid.UUID, limit int) ([]db.AuditLog, error) {
	return l.store.ListAuditLogs(ctx, actorAdminID, limit)
}
