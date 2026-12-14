package plan

import (
	"fmt"

	"github.com/oit-cyber/fiach/internal/asset"
)

// RegisterCheck returns the lines that tell the approver what the customer's
// asset register must hold for the item's asset. Every inventory the
// custodian ever signed still loads, so an operator can plan with an old one;
// the register is the copy the operator does not control. The values come
// from the inventory row, because that row is what the approver compares.
//
// It runs CheckAsset first and returns its error unchanged, so no checklist
// is ever printed for an item that approve refuses.
func RegisterCheck(it Item, inv *asset.Inventory) ([]string, error) {
	if err := CheckAsset(it, inv); err != nil {
		return nil, err
	}
	row := inv.ByID(it.AssetID)
	critical := "no"
	if row.Critical {
		critical = "yes"
	}
	// The row's FQDN is the host the collection was bound to. An old row can
	// map a register ID to a machine that has moved, so the approver checks
	// the host name as well as the ID. CheckAsset has already required class
	// IT and in scope.
	return []string{
		"Asset register check (refuse to approve on any difference):",
		fmt.Sprintf("  asset %q (fqdn %q): class IT, in scope, critical %s", it.AssetID, row.FQDN, critical),
	}, nil
}
