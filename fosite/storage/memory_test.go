// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ory/hydra/v2/fosite"
)

func TestMemoryStore_Authenticate(t *testing.T) {
	type fields struct {
		Users map[string]MemoryUserRelation
	}
	type args struct {
		in0    context.Context
		name   string
		secret string
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr error
	}{
		{
			name: "invalid_password",
			args: args{
				name:   "peter",
				secret: "invalid",
			},
			fields: fields{
				Users: map[string]MemoryUserRelation{
					"peter": {
						Username: "peter",
						Password: "secret",
					},
				},
			},
			// ResourceOwnerPasswordCredentialsGrantHandler expects ErrNotFound
			wantErr: fosite.ErrNotFound,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &MemoryStore{
				Users:      tt.fields.Users,
				usersMutex: sync.RWMutex{},
			}
			if _, err := s.Authenticate(tt.args.in0, tt.args.name, tt.args.secret); err == nil || !errors.Is(err, tt.wantErr) {
				t.Errorf("Authenticate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestMemoryStore_DeviceCodeInvalidation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	request := &fosite.DeviceRequest{
		UserCodeState: fosite.UserCodeAccepted,
		Request: fosite.Request{
			ID: "request-id",
			Session: &fosite.DefaultSession{
				ExpiresAt: map[fosite.TokenType]time.Time{
					fosite.DeviceCode: time.Now().Add(time.Hour),
				},
			},
		},
	}

	if err := store.CreateDeviceAuthSession(ctx, "device-code", "user-code", request); err != nil {
		t.Fatalf("CreateDeviceAuthSession() error = %v", err)
	}

	got, err := store.GetDeviceCodeSession(ctx, "device-code", nil)
	if err != nil {
		t.Fatalf("GetDeviceCodeSession() error = %v", err)
	}
	if got != request {
		t.Fatal("GetDeviceCodeSession() did not return the original request")
	}

	if err := store.InvalidateDeviceCodeSession(ctx, "device-code"); err != nil {
		t.Fatalf("InvalidateDeviceCodeSession() error = %v", err)
	}
	if err := store.InvalidateDeviceCodeSession(ctx, "device-code"); !errors.Is(err, fosite.ErrInvalidatedDeviceCode) {
		t.Fatalf("expected ErrInvalidatedDeviceCode on repeated invalidation, got %v", err)
	}

	got, err = store.GetDeviceCodeSession(ctx, "device-code", nil)
	if !errors.Is(err, fosite.ErrInvalidatedDeviceCode) {
		t.Fatalf("expected ErrInvalidatedDeviceCode, got %v", err)
	}
	if got != request {
		t.Fatal("GetDeviceCodeSession() did not return the original request after invalidation")
	}
}
