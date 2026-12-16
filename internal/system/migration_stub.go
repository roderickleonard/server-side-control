//go:build !linux

package system

import (
	"context"
	"errors"
)

// MigrationDeps carries what the migration needs from the panel config.
type MigrationDeps struct {
	DNS               DNSManager
	MySQLDefaultsFile string
}

var errMigrationUnsupported = errors.New("server migration is only supported on Linux")

func EnsureMigrationKey(context.Context) (MigrationKeyInfo, error) {
	return MigrationKeyInfo{}, errMigrationUnsupported
}

func CollectSourceInventory(context.Context, MigrationDeps) (SourceInventory, error) {
	return SourceInventory{}, errMigrationUnsupported
}

func CollectMigrationPreflight(context.Context, MigrationTarget, []string, MigrationDeps) (MigrationPreflight, error) {
	return MigrationPreflight{}, errMigrationUnsupported
}

func SwitchMigrationDNS(string, bool, DNSManager) (string, error) {
	return "", errMigrationUnsupported
}

func ReadMigrationDNSState(string) (bool, int, error) {
	return false, 0, errMigrationUnsupported
}

func MigrationJob(MigrationDeps) JobHandler {
	return func(context.Context, *JobContext) error { return errMigrationUnsupported }
}
