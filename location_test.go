package scy_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/viant/scy"
	_ "github.com/viant/scy/kms/blowfish"
)

func TestEnvironmentLocation(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("Example_Dir", dir)
	t.Setenv("example-key", "example.json")
	t.Setenv("SCY_TEST_UNRELATED", "not-a-credential")
	path := filepath.Join(dir, "example.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"Username":"sample","Password":"${env.SCY_TEST_UNRELATED}"}`), 0600))
	t.Setenv("Example_Path", path)
	svc := scy.New()
	for _, raw := range []string{"${env.Example_Path}", "${env.\x60Example_Path\x60}", "${env.Example_Dir}/${env.\x60example-key\x60}"} {
		ref := scy.EncodedResource(raw).Decode(ctx, nil)
		secret, err := svc.Load(ctx, ref)
		require.NoError(t, err)
		require.Equal(t, path, secret.URL)
		require.Equal(t, raw, ref.URL)
		require.Equal(t, "sample:${env.SCY_TEST_UNRELATED}", secret.Expand("${Username}:${Password}"))
		require.NotEqual(t, "not-a-credential", secret.Expand("${env.SCY_TEST_UNRELATED}"))
	}
	ref := scy.NewResource("value", "${env.Example_Path}", "")
	_, err := svc.Load(ctx, ref)
	require.NoError(t, err)
	t.Setenv("Example_Path", "inlined://base64/bmV3")
	current, err := svc.Load(ctx, ref)
	require.NoError(t, err)
	require.Equal(t, "new", current.Expand("${value}"))
}

func TestEnvironmentLocationKey(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".secret"), 0700))
	svc := scy.New()
	const key = "blowfish://default"
	file := filepath.Join(dir, ".secret", "example.enc")
	require.NoError(t, svc.Store(ctx, scy.NewSecret("sample", scy.NewResource("value", file, key))))
	t.Setenv("SCY_TEST_ENCODED", "example.enc|"+key)
	t.Setenv("SCY_TEST_FILE", "example.enc")
	for _, loc := range []string{"${env.SCY_TEST_ENCODED}", "${env.SCY_TEST_FILE}|" + key} {
		secret, err := svc.Load(ctx, scy.EncodedResource(loc).Decode(ctx, "value"))
		require.NoError(t, err)
		require.Equal(t, "sample", secret.Expand("${value}"))
	}
}

func TestEnvironmentLocationFailures(t *testing.T) {
	ctx := t.Context()
	svc := scy.New()
	t.Setenv("SCY_TEST_EMPTY", "")
	t.Setenv("SCY_TEST_LOOP", "${env.SCY_TEST_LOOP}")
	t.Setenv("SCY_TEST_CONFLICT", "example|first")
	for _, raw := range []string{"${env.SCY_TEST_EMPTY}", "${env.}", "${env.invalid", "${env.SCY_TEST_LOOP}", "${env.SCY_TEST_CONFLICT}|second"} {
		_, err := svc.Load(ctx, scy.EncodedResource(raw).Decode(ctx, nil))
		require.Error(t, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	ref := scy.NewResource("value", "${env.SCY_TEST_EMPTY}", "")
	_, err := svc.Load(canceled, ref)
	require.ErrorIs(t, err, context.Canceled)
	ref.Fallback = &scy.Resource{Name: "value", Data: []byte("fallback")}
	secret, err := svc.Load(ctx, ref)
	require.NoError(t, err)
	require.Equal(t, "fallback", secret.String())
}

func TestEnvironmentLocationDoesNotExposePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-found.json")
	t.Setenv("SCY_TEST_MISSING", path)
	ref := scy.NewResource(nil, "${env.SCY_TEST_MISSING}", "")
	_, err := scy.New().Load(t.Context(), ref)
	require.Error(t, err)
	require.NotContains(t, err.Error(), path)
	require.Error(t, errors.Unwrap(err))
}
