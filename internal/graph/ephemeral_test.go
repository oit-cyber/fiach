package graph

import (
	"errors"

	"github.com/dd0wney/graphdb/pkg/storage"
)

// OpenEphemeral opens an unencrypted scratch store that writes no WAL and no
// snapshot. It lives in a test file so that production code cannot open an
// unencrypted, unlocked store.
func OpenEphemeral(dir string, tenant string) (*Store, error) {
	if tenant == "" {
		return nil, errors.New("graph: tenant (customer ID) is empty")
	}
	gs, err := openStorage(storage.StorageConfig{DataDir: dir, Ephemeral: true})
	if err != nil {
		return nil, err
	}
	return &Store{gs: gs, tenant: tenant}, nil
}
