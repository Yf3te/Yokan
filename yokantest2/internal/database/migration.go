package database

import (
	"fmt"

	"gorm.io/gorm"
)

// AutoMigrate runs GORM migrations through a prepared-statement session.
//
// gorm.io/driver/postgres v1.5.x forces pgx simple protocol while introspecting
// existing tables in AutoMigrate. With pgx v5 this can mis-number LIMIT
// placeholders and fail with "insufficient arguments", causing later tables
// (for example poc_yamls) to never be created. A prepared migration session
// bypasses that broken simple-protocol path without changing normal query
// execution for the application.
func AutoMigrate(db *gorm.DB, values ...interface{}) error {
	if db == nil {
		return fmt.Errorf("database connection is nil")
	}
	migrationDB := db.Session(&gorm.Session{PrepareStmt: true})
	if !db.Config.PrepareStmt {
		if prepared, ok := migrationDB.ConnPool.(*gorm.PreparedStmtDB); ok {
			defer prepared.Close()
		}
	}
	return migrationDB.AutoMigrate(values...)
}
