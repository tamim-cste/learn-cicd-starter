package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name       string
		authHeader string
		wantKey    string
		wantErr    bool
		errIs      error // optional: sentinel error to match with errors.Is
	}{
		{
			name:       "valid ApiKey header",
			authHeader: "ApiKey my-secret-key",
			wantKey:    "my-secret-key",
			wantErr:    false,
		},
		{
			name:       "valid ApiKey with extra spaces in key",
			authHeader: "ApiKey  key-with-space",
			wantKey:    "", // splits into ["ApiKey", "", "key-with-space"] -> [1] is ""
			wantErr:    false,
		},
		{
			name:       "missing authorization header",
			authHeader: "",
			wantKey:    "",
			wantErr:    true,
			errIs:      ErrNoAuthHeaderIncluded,
		},
		{
			name:       "wrong scheme",
			authHeader: "Bearer some-token",
			wantKey:    "",
			wantErr:    true,
		},
		{
			name:       "header with no space (only one part)",
			authHeader: "ApiKey",
			wantKey:    "",
			wantErr:    true,
		},
		{
			name:       "lowercase scheme should fail",
			authHeader: "apikey my-secret-key",
			wantKey:    "",
			wantErr:    true,
		},
		{
			name:       "empty key after scheme",
			authHeader: "ApiKey ",
			wantKey:    "",
			wantErr:    false, // splitAuth = ["ApiKey", ""] -> len 2, returns ""
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			if tt.authHeader != "" {
				headers.Set("Authorization", tt.authHeader)
			}

			gotKey, err := GetAPIKey(headers)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if tt.errIs != nil && !errors.Is(err, tt.errIs) {
					t.Fatalf("expected error %v, got %v", tt.errIs, err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotKey != tt.wantKey {
				t.Fatalf("expected key %q, got %q", tt.wantKey, gotKey)
			}
		})
	}
}

// TestGetAPIKey_MultipleValues ensures the header lookup uses the first value
// when multiple Authorization headers are present.
func TestGetAPIKey_MultipleValues(t *testing.T) {
	headers := http.Header{}
	headers.Add("Authorization", "ApiKey first-key")
	headers.Add("Authorization", "ApiKey second-key")

	got, err := GetAPIKey(headers)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "first-key" {
		t.Fatalf("expected first-key, got %q", got)
	}
}

// TestGetAPIKey_NilHeader ensures the function doesn't panic on a nil header map.
func TestGetAPIKey_NilHeader(t *testing.T) {
	var headers http.Header // nil map

	_, err := GetAPIKey(headers)
	if !errors.Is(err, ErrNoAuthHeaderIncluded) {
		t.Fatalf("expected ErrNoAuthHeaderIncluded, got %v", err)
	}
}
