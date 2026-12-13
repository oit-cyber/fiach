// Package graph is the only package that imports graphdb.
package graph

import (
	// Keeps the module in go.mod and vendor/ until real code uses it.
	_ "github.com/dd0wney/graphdb/pkg/storage"
)
