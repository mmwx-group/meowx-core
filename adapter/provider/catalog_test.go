package provider

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCatalogMappingsAndLocalDialers(t *testing.T) {
	cfg := map[string]any{"type": "inline", "payload": []map[string]any{
		{"name": "exit", "type": "socks5", "server": "127.0.0.1", "port": 1080},
		{"name": "other", "type": "socks5", "server": "127.0.0.1", "port": 1081},
	}, "override": map[string]any{"additional-prefix": "P-", "dialer-proxy": "REJECT",
		"override-expr": []string{".port = 1082"}, "x-meowx-dialers": map[string]string{"exit": "front"}}}
	rows, err := CatalogMappings("source", cfg, nil)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Equal(t, "exit", rows[0].Original)
	require.Equal(t, "P-exit", rows[0].Config["name"])
	require.Equal(t, "front", rows[0].Config["dialer-proxy"])
	require.Equal(t, "REJECT", rows[1].Config["dialer-proxy"])
	require.EqualValues(t, 1082, rows[0].Config["port"])
	cfg["override"].(map[string]any)["x-meowx-dialers"] = map[string]string{"exit": ""}
	rows, err = CatalogMappings("source", cfg, nil)
	require.NoError(t, err)
	require.NotContains(t, rows[0].Config, "dialer-proxy")
	data := base64.StdEncoding.EncodeToString([]byte("trojan://example@127.0.0.1:443#shared"))
	rows, err = CatalogMappings("remote", map[string]any{"type": "http"}, []byte(data))
	require.NoError(t, err)
	require.Equal(t, "shared", rows[0].Original)
}
