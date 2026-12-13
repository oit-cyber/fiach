package graph

import (
	"errors"
	"fmt"

	"github.com/dd0wney/graphdb/pkg/encryption"
	"github.com/dd0wney/graphdb/pkg/storage"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

// Store is one customer's graph: an encrypted graphdb store in one folder,
// held under the Fiach lock, and read and written under one tenant.
type Store struct {
	gs     *storage.GraphStorage
	tenant string
	unlock func() error // nil for an ephemeral store
}

// Open opens the encrypted store in dir, creating it if absent. The tenant is
// the customer ID. The lock file is dir+".lock", so a second Open of the same
// folder fails with actionlog.ErrLocked.
func Open(dir string, key [32]byte, tenant string) (*Store, error) {
	if tenant == "" {
		return nil, errors.New("graph: tenant (customer ID) is empty")
	}
	if key == [32]byte{} {
		return nil, errors.New("graph: the key is 32 zero bytes")
	}
	engine, err := encryption.NewEngine(key[:])
	if err != nil {
		return nil, fmt.Errorf("graph: create encryption engine: %w", err)
	}
	unlock, err := actionlog.Lock(dir)
	if err != nil {
		return nil, err
	}
	gs, err := openStorage(storage.StorageConfig{
		DataDir:            dir,
		EncryptionEngine:   engine,
		UseDiskBackedEdges: false, // the edge store is not encrypted
	})
	if err != nil {
		return nil, errors.Join(err, unlock())
	}
	return &Store{gs: gs, tenant: tenant, unlock: unlock}, nil
}

// OpenEphemeral opens an unencrypted scratch store that writes no WAL and no
// snapshot. It is for tests.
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

func openStorage(cfg storage.StorageConfig) (*storage.GraphStorage, error) {
	gs, err := storage.NewGraphStorageWithConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("graph: open store: %w", err)
	}
	for _, label := range allLabels {
		rule := storage.UniquenessRule{Name: label + "_" + keyProperty, Label: label, PropertyKey: keyProperty}
		if err := gs.RegisterUniquenessRule(rule); err != nil {
			return nil, errors.Join(fmt.Errorf("graph: register uniqueness rule for %s: %w", label, err), gs.Close())
		}
	}
	return gs, nil
}

// Close closes the store and then releases the lock. It returns both errors
// if both fail.
func (s *Store) Close() error {
	err := s.gs.Close()
	if s.unlock == nil {
		return err
	}
	return errors.Join(err, s.unlock())
}
