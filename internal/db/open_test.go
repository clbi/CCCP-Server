package db

import "testing"

func TestPoolConfig(t *testing.T) {
	cfg, err := PoolConfig("postgres://u:p@localhost/cccp")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConns != MinPoolConns {
		t.Fatalf("default pool size %d, want %d", cfg.MaxConns, MinPoolConns)
	}
	cfg, err = PoolConfig("postgres://u:p@localhost/cccp?pool_max_conns=50")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConns != 50 {
		t.Fatalf("pool_max_conns ignored: %d", cfg.MaxConns)
	}
}
