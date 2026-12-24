package auth_test

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"testing"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func TestBootstrapAdminConcurrencyAndCookieSameSiteStrict(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })

	svc := auth.NewService(stores.Config, auth.Options{SecureCookies: true})

	// Cookie SameSite policy must be Strict on both set and clear cookies.
	setCookie := svc.BuildSessionCookie("raw-session-token")
	if setCookie.SameSite != http.SameSiteStrictMode || !setCookie.HttpOnly || !setCookie.Secure {
		t.Fatalf("unexpected session cookie: %+v", setCookie)
	}
	clearCookie := svc.BuildClearSessionCookie()
	if clearCookie.SameSite != http.SameSiteStrictMode || !clearCookie.HttpOnly || clearCookie.MaxAge != -1 {
		t.Fatalf("unexpected clear session cookie: %+v", clearCookie)
	}

	// Concurrent BootstrapAdmin calls must allow exactly one admin to be created.
	const workers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	succeeded := 0
	alreadyInit := 0
	var otherErrs []error

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := svc.BootstrapAdmin(ctx, "admin", "supersecretpass")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				succeeded++
			case errors.Is(err, auth.ErrAlreadyInitialized):
				alreadyInit++
			default:
				otherErrs = append(otherErrs, err)
			}
		}(i)
	}
	wg.Wait()

	if succeeded != 1 || alreadyInit != workers-1 || len(otherErrs) != 0 {
		t.Fatalf("concurrent BootstrapAdmin: succeeded=%d alreadyInit=%d otherErrs=%v", succeeded, alreadyInit, otherErrs)
	}
	count, err := stores.Config.CountUsers(ctx)
	if err != nil || count != 1 {
		t.Fatalf("CountUsers = (%d, %v), want (1, nil)", count, err)
	}
}

func TestVerifyPasswordRejectsMalformedOrEmptyHash(t *testing.T) {
	hash, err := auth.HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !auth.VerifyPassword("correct-horse-battery", hash) {
		t.Fatalf("expected valid password to verify")
	}
	if auth.VerifyPassword("wrong-password", hash) {
		t.Fatalf("expected wrong password to fail verification")
	}
	for _, bad := range []string{"", "argon2id$1$65536$4$$", "argon2id$1$65536$4$AAAA$", "argon2id$1$65536$4$$AAAA"} {
		if auth.VerifyPassword("anything", bad) {
			t.Fatalf("expected malformed hash %q to fail verification", bad)
		}
	}
}
